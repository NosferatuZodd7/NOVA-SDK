// SPDX-License-Identifier: Apache-2.0
#include "nova/mock_bridge.hpp"

#include <algorithm>
#include <condition_variable>
#include <deque>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>
#include <thread>

#include "nova/protocol.hpp"
#include "ws_server.hpp"

namespace nova::mock {

namespace proto = protocol;
using nlohmann::json;
using Clock = std::chrono::steady_clock;
using proto::ErrorInfo;

namespace {

// Thrown by handlers; turned into an error response.
struct Fail {
    ErrorInfo error;
    Fail(ErrorCode c, std::string m, json details = json::object()) : error(ErrorInfo::make(c, std::move(m), std::move(details))) {}
};

json load_fixture(const std::string& dir, const std::string& name, bool required) {
    std::ifstream in(dir + "/" + name);
    if (!in) {
        if (required) throw std::runtime_error("mock bridge: missing fixture " + dir + "/" + name);
        return json();
    }
    std::stringstream ss;
    ss << in.rdbuf();
    json j = json::parse(ss.str(), nullptr, false);
    if (j.is_discarded()) throw std::runtime_error("mock bridge: malformed JSON in fixture " + name);
    return j;
}

const json& param(const proto::Request& r, const char* key) {
    auto it = r.params.find(key);
    if (it == r.params.end()) throw Fail(ErrorCode::InvalidRequest, std::string("missing param: ") + key);
    return *it;
}

std::string param_str(const proto::Request& r, const char* key, std::size_t max_len = 128) {
    const json& v = param(r, key);
    if (!v.is_string() || v.get<std::string>().empty() || v.get<std::string>().size() > max_len)
        throw Fail(ErrorCode::InvalidRequest, std::string("param must be a non-empty string: ") + key);
    return v.get<std::string>();
}

std::string param_hex(const proto::Request& r, const char* key, std::size_t len) {
    std::string v = param_str(r, key);
    if (!proto::is_lower_hex(v, len))
        throw Fail(ErrorCode::InvalidRequest, std::string(key) + " must be " + std::to_string(len) + " lowercase hex");
    return v;
}

// Returns (offset, limit) from {cursor?, limit?}.
std::pair<std::size_t, std::size_t> page_params(const proto::Request& r) {
    std::size_t offset = 0, limit = 50;
    if (auto it = r.params.find("limit"); it != r.params.end()) {
        if (!it->is_number_integer() || it->get<long long>() < 1 || it->get<long long>() > (long long)proto::kMaxPageLimit)
            throw Fail(ErrorCode::InvalidRequest, "limit must be an integer in 1..200");
        limit = it->get<std::size_t>();
    }
    if (auto it = r.params.find("cursor"); it != r.params.end() && !it->is_null()) {
        std::string c = it->is_string() ? it->get<std::string>() : std::string();
        if (c.empty() || c.size() > 9 || c.find_first_not_of("0123456789") != std::string::npos)
            throw Fail(ErrorCode::InvalidRequest, "invalid cursor");
        offset = std::stoul(c);
    }
    return {offset, limit};
}

json make_page(const json& items, std::size_t offset, std::size_t limit) {
    json out = {{"items", json::array()}};
    for (std::size_t i = offset; i < items.size() && i < offset + limit; ++i) out["items"].push_back(items[i]);
    out["next_cursor"] = offset + limit < items.size() ? json(std::to_string(offset + limit)) : json(nullptr);
    return out;
}

int level_rank(const std::string& l) {
    if (l == "debug") return 0;
    if (l == "info") return 1;
    if (l == "warn") return 2;
    if (l == "error") return 3;
    return -1;
}

}  // namespace

struct MockBridge::Impl {
    struct Device {
        std::string id, secret, name, kind, paired_at;
        ScopeSet scopes;
    };
    struct Conn {
        Peer peer;
        std::string server_nonce;
        bool authed = false;
        bool expired = false;  // SESSION_EXPIRED was sent; the next message closes the connection
        bool login_done = false;
        std::string device_id;
        ScopeSet scopes;
        proto::Digest256 key{};
        std::uint64_t last_seq = 0;
        Clock::time_point session_expiry;
        std::string session_id, started_at;
        std::vector<std::string> patterns;
        double tokens = 40;
        int in_flight = 0;  // delayed requests not answered yet
        Clock::time_point last_refill = Clock::now();
    };
    struct Pairing {
        std::string id, code, client_nonce, client_name, kind;
        ScopeSet scopes;
        Clock::time_point expires;
        int failures = 0;
        std::uint64_t conn = 0;  // only this connection may complete it
    };
    struct JobRec {
        proto::Job job;
        std::string method, idem_key, target;  // target: plugin id for setEnabled
        bool enable = false;
        Clock::time_point idem_expiry;
        int step = 0;
    };

    MockBridgeConfig cfg;
    mutable std::mutex mu;
    std::map<std::uint64_t, Conn> conns;
    std::uint64_t next_conn = 1;
    std::map<std::string, Device> devices;
    std::optional<Pairing> pairing;
    std::map<std::string, JobRec> jobs;
    std::uint64_t next_job = 1, event_seq = 0, next_session = 1;
    std::string instance = proto::random_hex(4);
    Clock::time_point started = Clock::now();
    std::map<std::string, std::chrono::milliseconds> delays;
    std::map<std::string, std::deque<Clock::time_point>> failed_logins;  // by address

    // fixtures
    json system, caps_fixture, library, plugins, profiles, telemetry, diagnostics, notifications;
    std::string provider_id = "mock";
    std::optional<std::string> active_profile;

    // timers
    std::multimap<Clock::time_point, std::function<void()>> timers;
    std::condition_variable timer_cv;
    bool stopping = false;
    std::thread timer_thread;

    std::unique_ptr<detail::WsServer> server;

    void log(const std::string& s) const {
        if (cfg.log) cfg.log(s);
    }

    void load(const std::string& dir) {
        system = load_fixture(dir, "system.json", true);
        caps_fixture = load_fixture(dir, "capabilities.json", true);
        library = load_fixture(dir, "library.json", false);
        plugins = load_fixture(dir, "plugins.json", false);
        profiles = load_fixture(dir, "profiles.json", false);
        telemetry = load_fixture(dir, "telemetry.json", false);
        diagnostics = load_fixture(dir, "diagnostics.json", false);
        notifications = load_fixture(dir, "notifications.json", false);
        if (!caps_fixture.is_object() || !caps_fixture.contains("capabilities") ||
            !caps_fixture["capabilities"].is_array())
            throw std::runtime_error("mock bridge: capabilities.json must be {\"capabilities\": [...]}");
        provider_id = caps_fixture.value("provider", "mock");
        for (auto& c : caps_fixture["capabilities"]) {
            if (cfg.unavailable_sample && (c["id"] == "telemetry.metrics" || c["id"] == "games.library")) {
                c["supported"] = c["id"] == "games.library";
                c["available"] = false;
                c["limitations"] = json::array({"sample state from --with-unavailable-sample"});
            }
            c["granted"] = false;
            if (!c.contains("provider")) c["provider"] = provider_id;
            if (!proto::capability_from_json(c)) throw std::runtime_error("mock bridge: malformed capability " + c.dump());
        }
        if (profiles.is_object() && profiles.contains("active_profile") && profiles["active_profile"].is_string())
            active_profile = profiles["active_profile"].get<std::string>();
        auto ensure = [](json& j, const char* key) {
            if (!j.is_object()) j = json::object();
            if (!j.contains(key)) j[key] = json::array();
        };
        ensure(library, "items");
        ensure(plugins, "plugins");
        ensure(profiles, "profiles");
        ensure(telemetry, "metrics");
        ensure(diagnostics, "logs");
        ensure(notifications, "notifications");
    }

    // ---------------------------------------------------------------- timers

    void schedule(std::chrono::milliseconds delay, std::function<void()> fn) {
        timers.emplace(Clock::now() + delay, std::move(fn));
        timer_cv.notify_all();
    }

    void timer_loop() {
        std::unique_lock<std::mutex> lock(mu);
        while (!stopping) {
            if (timers.empty()) {
                timer_cv.wait(lock);
                continue;
            }
            auto due = timers.begin()->first;
            if (Clock::now() < due) {
                timer_cv.wait_until(lock, due);
                continue;
            }
            auto fn = std::move(timers.begin()->second);
            timers.erase(timers.begin());
            fn();  // runs with mu held
        }
    }

    // ---------------------------------------------------------------- sending

    void send(Conn& c, const std::string& text) { c.peer.deliver(text); }
    void respond(Conn& c, const proto::Response& r) { send(c, proto::encode(r)); }

    proto::Event make_event(const std::string& name, json payload, std::optional<std::string> cid) {
        proto::Event e;
        e.event = name;
        e.seq = ++event_seq;
        e.event_id = "e-" + instance + "-" + std::to_string(e.seq);
        e.ts = proto::now_timestamp();
        e.correlation_id = std::move(cid);
        e.payload = std::move(payload);
        return e;
    }

    void broadcast(const std::string& name, json payload, std::optional<std::string> cid = std::nullopt) {
        auto text = proto::encode(make_event(name, std::move(payload), std::move(cid)));
        for (auto& [id, c] : conns) {
            if (!c.authed) continue;
            for (const auto& p : c.patterns)
                if (proto::event_pattern_matches(p, name)) {
                    send(c, text);
                    break;
                }
        }
    }

    void close_conn(std::uint64_t id) {
        auto it = conns.find(id);
        if (it == conns.end()) return;
        auto peer = it->second.peer;
        bool authed = it->second.authed, expired = it->second.expired;
        std::string dev = it->second.device_id, sid = it->second.session_id;
        conns.erase(it);
        peer.close();
        if (authed) broadcast("session.ended", {{"session_id", sid}, {"device_id", dev}});
        if (authed || expired) broadcast("device.disconnected", {{"device_id", dev}});
    }

    // ---------------------------------------------------------------- capabilities

    const json* find_cap(const std::string& id) const {
        for (const auto& c : caps_fixture["capabilities"])
            if (c["id"] == id) return &c;
        return nullptr;
    }

    json manifest_for(const Conn& c) const {
        json out = json::array();
        for (auto cap : caps_fixture["capabilities"]) {
            const auto& pr = cap["permission_required"];
            bool granted = pr.is_null() || (proto::scope_from_string(pr.get<std::string>()) &&
                                            c.scopes.has(*proto::scope_from_string(pr.get<std::string>())));
            cap["granted"] = granted;
            out.push_back(std::move(cap));
        }
        return out;
    }

    // ---------------------------------------------------------------- jobs

    json start_job(const proto::Request& req, const std::string& kind, const std::string& target, bool enable) {
        if (req.idempotency_key) {
            for (auto& [id, j] : jobs)
                if (j.method == req.method && j.idem_key == *req.idempotency_key && Clock::now() < j.idem_expiry)
                    return proto::to_json(j.job);
        }
        JobRec rec;
        rec.job.job_id = "job-" + std::to_string(next_job++);
        rec.job.kind = kind;
        rec.job.state = proto::JobState::Queued;
        rec.job.phase = "queued";
        rec.job.created_at = rec.job.updated_at = proto::now_timestamp();
        rec.method = req.method;
        rec.idem_key = req.idempotency_key.value_or("");
        rec.idem_expiry = Clock::now() + std::chrono::minutes(10);
        rec.target = target;
        rec.enable = enable;
        std::string id = rec.job.job_id;
        jobs.emplace(id, rec);
        schedule(cfg.job_step_interval, [this, id] { step_job(id); });
        return proto::to_json(rec.job);
    }

    void step_job(const std::string& id) {
        auto it = jobs.find(id);
        if (it == jobs.end() || proto::is_terminal(it->second.job.state)) return;
        auto& r = it->second;
        auto& j = r.job;
        j.updated_at = proto::now_timestamp();
        if (j.state == proto::JobState::Queued) {
            j.state = proto::JobState::Running;
            j.phase = "running";
            broadcast("job.started", proto::to_json(j), j.job_id);
        } else {
            ++r.step;
            j.progress = std::min(1.0, double(r.step) / double(std::max(1, cfg.job_steps)));
            if (r.step >= cfg.job_steps) {
                finish_job(r);
                broadcast(std::string(proto::job_event_name(j.state, false)), proto::to_json(j), j.job_id);
                return;
            }
            broadcast("job.progress", proto::to_json(j), j.job_id);
        }
        schedule(cfg.job_step_interval, [this, id] { step_job(id); });
    }

    void finish_job(JobRec& r) {
        auto& j = r.job;
        j.phase = "done";
        if (r.method == "plugins.setEnabled") {
            json* plugin = nullptr;
            for (auto& p : plugins["plugins"])
                if (p["id"] == r.target) plugin = &p;
            if (!plugin || plugin->value("fail_on_toggle", false)) {
                j.state = proto::JobState::Failed;
                j.error = ErrorInfo::make(ErrorCode::BackendError, "plugin loader rejected the change");
                return;
            }
            (*plugin)["enabled"] = r.enable;
            j.result = json{{"id", r.target}, {"enabled", r.enable}, {"effective", "next_load"}};
        } else {
            j.result = json{{"generated_at", proto::now_timestamp()},
                            {"summary", "mock diagnostics report"},
                            {"health", diagnostics.value("health", json{{"status", "ok"}, {"checks", json::array()}})}};
        }
        j.state = proto::JobState::Completed;
        j.progress = 1.0;
    }

    // ---------------------------------------------------------------- handlers

    json handle(std::uint64_t cid, Conn& c, const proto::Request& req, std::vector<std::function<void()>>& after) {
        const std::string& m = req.method;
        if (m == "auth.pair.begin") return pair_begin(cid, req);
        if (m == "auth.pair.complete") return pair_complete(cid, c, req);
        if (m == "auth.login") return login(c, req);
        if (m == "auth.devices.list") {
            json out = json::array();
            for (const auto& [id, d] : devices)
                out.push_back({{"device_id", d.id}, {"client_name", d.name}, {"client_kind", d.kind},
                               {"granted_scopes", d.scopes.to_strings()}, {"paired_at", d.paired_at}});
            return {{"devices", out}};
        }
        if (m == "auth.devices.revoke") {
            std::string id = param_str(req, "device_id");
            if (!devices.erase(id)) throw Fail(ErrorCode::NotFound, "unknown device");
            after.push_back([this, id] {
                std::vector<std::uint64_t> victims;
                for (const auto& [k, cc] : conns)
                    if (cc.device_id == id) victims.push_back(k);
                for (auto k : victims) close_conn(k);
            });
            return {{"revoked", id}};
        }
        if (m == "system.getInfo") {
            json info = {{"bridge_version", system.value("bridge_version", "0.0.0-mock")},
                         {"protocol_version", std::string(proto::kProtocolVersion)},
                         {"platform", system.value("platform", "host")}};
            if (c.authed) {
                if (system.contains("firmware")) info["firmware"] = system["firmware"];
                info["provider"] = system.value("provider", json{{"id", provider_id}, {"name", provider_id}, {"version", "0"}});
            }
            return info;
        }
        if (m == "system.getStatus") {
            auto up = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started).count();
            return {{"uptime_ms", up}, {"connections", conns.size()}, {"lan_enabled", system.value("lan_enabled", false)}};
        }
        if (m == "system.getCapabilities") return {{"capabilities", manifest_for(c)}};
        if (m == "system.getHealth")
            return system.value("health", json{{"status", "ok"}, {"checks", json::array()}});
        if (m == "games.getActive") return library.value("active", json(nullptr));
        if (m == "games.getLibrary") {
            auto [off, lim] = page_params(req);
            return make_page(library["items"], off, lim);
        }
        if (m == "sessions.list") {
            json out = json::array();
            for (const auto& [k, cc] : conns)
                if (cc.authed) out.push_back(session_json(cc));
            return {{"sessions", out}};
        }
        if (m == "sessions.getActive") return session_json(c);
        if (m == "plugins.list") return {{"plugins", plugins["plugins"]}};
        if (m == "plugins.getInfo" || m == "plugins.getHealth") {
            std::string id = param_str(req, "id");
            for (const auto& p : plugins["plugins"])
                if (p["id"] == id) {
                    if (m == "plugins.getInfo") return p;
                    return p.value("health", json{{"status", "ok"}, {"checks", json::array()}});
                }
            throw Fail(ErrorCode::NotFound, "unknown plugin");
        }
        if (m == "plugins.setEnabled") {
            std::string id = param_str(req, "id");
            const json& en = param(req, "enabled");
            if (!en.is_boolean()) throw Fail(ErrorCode::InvalidRequest, "enabled must be a boolean");
            bool found = false;
            for (const auto& p : plugins["plugins"]) found = found || p["id"] == id;
            if (!found) throw Fail(ErrorCode::NotFound, "unknown plugin");
            return start_job(req, "plugins.setEnabled", id, en.get<bool>());
        }
        if (m == "telemetry.getMetrics") {
            json metrics = telemetry["metrics"];
            for (auto& x : metrics) x["ts"] = proto::now_timestamp();
            return {{"metrics", metrics}};
        }
        if (m == "profiles.list") {
            json list = profiles["profiles"];
            for (auto& p : list) p["active"] = active_profile && p["id"] == *active_profile;
            return {{"profiles", list}, {"active_profile", active_profile ? json(*active_profile) : json(nullptr)}};
        }
        if (m == "profiles.get" || m == "profiles.apply") {
            std::string id = param_str(req, "id");
            for (auto p : profiles["profiles"])
                if (p["id"] == id) {
                    if (m == "profiles.apply") {
                        active_profile = id;
                        return {{"active_profile", id}};
                    }
                    p["active"] = active_profile && *active_profile == id;
                    return p;
                }
            throw Fail(ErrorCode::NotFound, "unknown profile");
        }
        if (m == "profiles.reset") {
            active_profile.reset();
            return {{"active_profile", nullptr}};
        }
        if (m == "diagnostics.getHealth")
            return diagnostics.value("health", json{{"status", "ok"}, {"checks", json::array()}});
        if (m == "diagnostics.getLogs") {
            auto [off, lim] = page_params(req);
            int min_level = 0;
            if (auto it = req.params.find("level"); it != req.params.end()) {
                min_level = it->is_string() ? level_rank(it->get<std::string>()) : -1;
                if (min_level < 0) throw Fail(ErrorCode::InvalidRequest, "level must be debug|info|warn|error");
            }
            json filtered = json::array();
            for (const auto& e : diagnostics["logs"])
                if (level_rank(e.value("level", "info")) >= min_level) filtered.push_back(e);
            return make_page(filtered, off, lim);
        }
        if (m == "diagnostics.getReport") return start_job(req, "diagnostics.report", "", false);
        if (m == "notifications.list") return {{"notifications", notifications["notifications"]}};
        if (m == "notifications.acknowledge") {
            std::string id = param_str(req, "id");
            for (auto& n : notifications["notifications"])
                if (n["id"] == id) {
                    n["acknowledged"] = true;
                    return {{"id", id}, {"acknowledged", true}};
                }
            throw Fail(ErrorCode::NotFound, "unknown notification");
        }
        if (m == "events.subscribe" || m == "events.unsubscribe") {
            std::vector<std::string> pats;
            auto it = req.params.find("events");
            if (it != req.params.end()) {
                if (!it->is_array() || it->empty() || it->size() > 32)
                    throw Fail(ErrorCode::InvalidRequest, "events must be an array of 1..32 patterns");
                for (const auto& p : *it) {
                    if (!p.is_string() || !proto::is_valid_event_pattern(p.get<std::string>()))
                        throw Fail(ErrorCode::InvalidRequest, "invalid event pattern");
                    pats.push_back(p.get<std::string>());
                }
            } else if (m == "events.subscribe") {
                throw Fail(ErrorCode::InvalidRequest, "missing param: events");
            }
            if (m == "events.subscribe") {
                auto next = c.patterns;
                for (auto& p : pats)
                    if (std::find(next.begin(), next.end(), p) == next.end()) next.push_back(p);
                // PROTOCOL.md 8: at most 64 patterns per connection; a subscribe over it changes nothing.
                if (next.size() > 64) throw Fail(ErrorCode::InvalidRequest, "at most 64 patterns per connection");
                c.patterns = std::move(next);
            } else if (it == req.params.end()) {
                c.patterns.clear();
            } else {
                for (auto& p : pats) c.patterns.erase(std::remove(c.patterns.begin(), c.patterns.end(), p), c.patterns.end());
            }
            return {{"subscribed", c.patterns}};
        }
        if (m == "jobs.get" || m == "jobs.cancel") {
            std::string id = param_str(req, "job_id");
            auto it = jobs.find(id);
            if (it == jobs.end()) throw Fail(ErrorCode::NotFound, "unknown job");
            auto& j = it->second.job;
            if (m == "jobs.cancel") {
                if (proto::is_terminal(j.state)) throw Fail(ErrorCode::Conflict, "job already finished");
                j.state = proto::JobState::Cancelled;
                j.phase = "cancelled";
                j.updated_at = proto::now_timestamp();
                json payload = proto::to_json(j);
                after.push_back([this, payload, id] { broadcast("job.cancelled", payload, id); });
            }
            return proto::to_json(j);
        }
        if (m == "jobs.list") {
            json out = json::array();
            for (const auto& [id, r] : jobs) out.push_back(proto::to_json(r.job));
            return {{"jobs", out}};
        }
        (void)cid;
        throw Fail(ErrorCode::MethodNotFound, "method not implemented by the mock");
    }

    json session_json(const Conn& c) const {
        auto d = devices.find(c.device_id);
        return {{"session_id", c.session_id},
                {"device_id", c.device_id},
                {"client_name", d != devices.end() ? d->second.name : ""},
                {"client_kind", d != devices.end() ? d->second.kind : ""},
                {"started_at", c.started_at},
                {"active", c.authed}};
    }

    json pair_begin(std::uint64_t cid, const proto::Request& req) {
        std::string name = param_str(req, "client_name", 64);
        auto kind = proto::client_kind_from_string(param_str(req, "client_kind"));
        if (!kind) throw Fail(ErrorCode::InvalidRequest, "client_kind must be tv or desktop");
        std::string nonce = param_hex(req, "client_nonce", 32);
        ScopeSet requested = proto::default_scopes(*kind);
        if (auto it = req.params.find("requested_scopes"); it != req.params.end()) {
            if (!it->is_array()) throw Fail(ErrorCode::InvalidRequest, "requested_scopes must be an array");
            // PROTOCOL.md 4.1: unknown names (from a newer minor) are ignored; only unknown names = no scope.
            ScopeSet known;
            for (const auto& s : *it) {
                if (!s.is_string()) throw Fail(ErrorCode::InvalidRequest, "requested_scopes must be strings");
                if (auto sc = proto::scope_from_string(s.get<std::string>())) known.add(*sc);
            }
            if (!it->empty()) requested = known;
        }
        if (pairing && Clock::now() < pairing->expires) throw Fail(ErrorCode::Conflict, "another pairing is pending");
        ScopeSet approvable = proto::default_scopes(*kind);
        if (cfg.approve_privileged_scopes) approvable = approvable.unite(proto::privileged_scopes());
        Pairing p;
        p.id = "pair-" + proto::random_hex(8);
        p.conn = cid;
        p.code = cfg.pairing_code.value_or(proto::generate_pairing_code());
        p.client_nonce = nonce;
        p.client_name = name;
        p.kind = std::string(proto::to_string(*kind));
        p.scopes = requested.intersect(approvable);
        p.expires = Clock::now() + cfg.pairing_ttl;
        if (cfg.on_pairing_code) cfg.on_pairing_code(p.code, name);
        log("pairing started for client '" + name + "' (" + p.kind + ")");
        pairing = p;
        return {{"pairing_id", p.id}, {"expires_in_ms", cfg.pairing_ttl.count()}};
    }

    // Failed auth.login and auth.pair.complete proofs share one limit per remote address (PROTOCOL.md §4).
    std::deque<Clock::time_point>& auth_failures(const Conn& c) {
        std::string addr = c.peer.remote_address.substr(0, c.peer.remote_address.rfind(':'));
        auto& fails = failed_logins[addr];
        while (!fails.empty() && Clock::now() - fails.front() > std::chrono::minutes(1)) fails.pop_front();
        if (cfg.rate_limits && fails.size() >= 5)
            throw Fail(ErrorCode::RateLimited, "too many failed authentication attempts", {{"retry_after_ms", 60000}});
        return fails;
    }

    json pair_complete(std::uint64_t cid, const Conn& c, const proto::Request& req) {
        auto& fails = auth_failures(c);
        std::string id = param_str(req, "pairing_id");
        std::string proof = param_hex(req, "proof", 64);
        // Unknown, expired or another connection's pairing: NOT_FOUND, not a failed authentication (PROTOCOL.md 4.2).
        if (!pairing || pairing->id != id || pairing->conn != cid) throw Fail(ErrorCode::NotFound, "no such pending pairing");
        if (Clock::now() >= pairing->expires) {
            pairing.reset();
            throw Fail(ErrorCode::NotFound, "pairing expired");
        }
        if (!proto::constant_time_equal(proof, proto::pairing_proof(pairing->code, id, pairing->client_nonce))) {
            if (++pairing->failures >= 3) pairing.reset();
            fails.push_back(Clock::now());
            throw Fail(ErrorCode::Unauthenticated, "wrong pairing code");
        }
        Device d{"dev-" + proto::random_hex(8), proto::generate_device_secret(), pairing->client_name, pairing->kind,
                 proto::now_timestamp(), pairing->scopes};
        pairing.reset();
        devices[d.id] = d;
        log("device paired: " + d.id);
        return {{"device_id", d.id}, {"device_secret", d.secret}, {"granted_scopes", d.scopes.to_strings()}};
    }

    json login(Conn& c, const proto::Request& req) {
        if (c.login_done) throw Fail(ErrorCode::Conflict, "already logged in on this connection");
        auto& fails = auth_failures(c);
        std::string dev_id = param_str(req, "device_id");
        std::string nonce = param_hex(req, "client_nonce", 32);
        std::string proof = param_hex(req, "proof", 64);
        auto it = devices.find(dev_id);
        auto expected = it == devices.end() ? std::nullopt : proto::login_proof(it->second.secret, c.server_nonce, nonce);
        if (!expected || !proto::constant_time_equal(*expected, proof)) {
            fails.push_back(Clock::now());
            log("login failed");
            throw Fail(ErrorCode::Unauthenticated, "unknown device or bad proof");
        }
        c.login_done = c.authed = true;
        c.device_id = dev_id;
        c.scopes = it->second.scopes;
        c.key = *proto::derive_session_key(it->second.secret, c.server_nonce, nonce);
        c.last_seq = 0;
        c.session_expiry = Clock::now() + cfg.session_ttl;
        c.session_id = "s-" + std::to_string(next_session++);
        c.started_at = proto::now_timestamp();
        broadcast("device.connected",
                  {{"device_id", dev_id}, {"client_name", it->second.name}, {"client_kind", it->second.kind}});
        broadcast("session.started", {{"session_id", c.session_id}, {"device_id", dev_id}});
        log("login ok: " + dev_id);
        return {{"session_expires_in_ms", cfg.session_ttl.count()},
                {"granted_scopes", c.scopes.to_strings()},
                {"capabilities", manifest_for(c)}};
    }

    // ---------------------------------------------------------------- dispatch

    bool rate_ok(Conn& c) {
        if (!cfg.rate_limits) return true;
        auto now = Clock::now();
        double dt = std::chrono::duration<double>(now - c.last_refill).count();
        c.last_refill = now;
        c.tokens = std::min(40.0, c.tokens + dt * 20.0);
        if (c.tokens < 1.0) return false;
        c.tokens -= 1.0;
        return true;
    }

    void process(std::uint64_t cid, const std::string& text) {
        auto it = conns.find(cid);
        if (it == conns.end()) return;
        Conn& c = it->second;
        if (c.expired) return close_conn(cid);  // PROTOCOL.md 4.3: the message after SESSION_EXPIRED closes
        // PROTOCOL.md 3.1: the limits come first; the excess request is refused, not executed.
        if (c.in_flight >= 64 || !rate_ok(c)) {
            auto d = proto::decode_request(text);
            const bool burst = c.in_flight < 64;
            respond(c, proto::Response::failure(d.id, ErrorInfo::make(ErrorCode::RateLimited,
                                                                       burst ? "rate limit exceeded" : "more than 64 requests in flight",
                                                                       {{"retry_after_ms", 100}})));
            return;
        }
        auto d = proto::decode_request(text);
        if (!d) {
            respond(c, proto::Response::failure(d.id, d.error));
            return;
        }
        const proto::Request& req = *d.value;
        auto fail = [&](ErrorCode code, const std::string& msg) {
            respond(c, proto::Response::failure(req.id, ErrorInfo::make(code, msg)));
        };
        if (c.authed) {
            if (!req.seq || !req.mac || !proto::verify_mac(c.key, text, *req.mac) || *req.seq <= c.last_seq) {
                log("replay/mac check failed; closing connection");
                fail(ErrorCode::ReplayDetected, "bad mac or non-increasing seq");
                close_conn(cid);
                return;
            }
            c.last_seq = *req.seq;
            if (Clock::now() >= c.session_expiry) {
                c.authed = false;
                c.expired = true;
                broadcast("session.ended", {{"session_id", c.session_id}, {"device_id", c.device_id}});
                return fail(ErrorCode::SessionExpired, "session expired");
            }
        }
        const proto::MethodInfo* mi = proto::find_method(req.method);
        if (!mi) return fail(ErrorCode::MethodNotFound, "unknown method " + req.method);
        if (!c.authed && !mi->allowed_before_login) return fail(ErrorCode::Unauthenticated, "login required");
        const json* cap = nullptr;
        if (c.authed && !mi->capability.empty()) {
            cap = find_cap(std::string(mi->capability));
            if (!cap || !(*cap)["supported"].get<bool>())
                return fail(ErrorCode::CapabilityUnsupported, "capability " + std::string(mi->capability) + " not supported");
        }
        // PROTOCOL.md 4.2: a device may revoke itself without ADMIN_OPERATIONS.
        auto target = req.params.find("device_id");
        const bool self_revoke = req.method == "auth.devices.revoke" && target != req.params.end() &&
                                 target->is_string() && *target == c.device_id;
        if (c.authed && mi->scope && !c.scopes.has(*mi->scope) && !self_revoke)
            return fail(ErrorCode::PermissionDenied, "requires scope " + std::string(proto::to_string(*mi->scope)));
        if (cap && !(*cap)["available"].get<bool>())
            return fail(ErrorCode::CapabilityUnavailable, "capability " + std::string(mi->capability) + " unavailable");

        auto delay = delays.find(req.method);
        if (delay != delays.end() && delay->second.count() > 0) {
            ++c.in_flight;
            if (req.deadline_ms && std::chrono::milliseconds(*req.deadline_ms) <= delay->second) {
                std::string id = req.id;
                schedule(std::chrono::milliseconds(*req.deadline_ms), [this, cid, id] {
                    auto ci = conns.find(cid);
                    if (ci == conns.end()) return;
                    --ci->second.in_flight;
                    respond(ci->second, proto::Response::failure(id, ErrorInfo::make(ErrorCode::DeadlineExceeded, "deadline exceeded")));
                });
                return;
            }
            proto::Request copy = req;
            schedule(delay->second, [this, cid, copy] {
                auto ci = conns.find(cid);
                if (ci == conns.end()) return;
                --ci->second.in_flight;
                execute(cid, ci->second, copy);
            });
            return;
        }
        execute(cid, c, req);
    }

    void execute(std::uint64_t cid, Conn& c, const proto::Request& req) {
        std::vector<std::function<void()>> after;
        proto::Response resp;
        try {
            resp = proto::Response::success(req.id, handle(cid, c, req, after));
        } catch (const Fail& f) {
            resp = proto::Response::failure(req.id, f.error);
        } catch (const std::exception& e) {
            log(std::string("internal error: ") + e.what());
            resp = proto::Response::failure(req.id, ErrorInfo::make(ErrorCode::Internal, "internal error"));
        }
        respond(c, resp);
        for (auto& fn : after) fn();
    }
};

MockBridge::MockBridge(MockBridgeConfig config) : impl_(std::make_unique<Impl>()) {
    impl_->cfg = std::move(config);
    if (impl_->cfg.pairing_code) {
        const auto& code = *impl_->cfg.pairing_code;
        if (code.size() != 6 || code.find_first_not_of("0123456789") != std::string::npos)
            throw std::runtime_error("mock bridge: pairing code must be 6 digits");
    }
    impl_->load(impl_->cfg.fixtures_dir);
    impl_->timer_thread = std::thread([this] { impl_->timer_loop(); });
}

MockBridge::~MockBridge() {
    stop();
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        impl_->stopping = true;
        impl_->timers.clear();
        impl_->timer_cv.notify_all();
    }
    impl_->timer_thread.join();
}

std::unique_ptr<ITransport> MockBridge::make_transport() { return make_inprocess_transport(*this); }
TransportFactory MockBridge::transport_factory() {
    return [this] { return make_transport(); };
}

Result<std::uint16_t> MockBridge::listen(const std::string& host, std::uint16_t port) {
    if (impl_->server) return make_error(ErrorCode::Conflict, "already listening");
    impl_->server = std::make_unique<detail::WsServer>(*this);
    auto r = impl_->server->start(host, port);
    if (!r) impl_->server.reset();
    else impl_->log("listening on " + host + ":" + std::to_string(*r) + std::string(proto::kDefaultPath));
    return r;
}

void MockBridge::stop() {
    if (impl_->server) {
        impl_->server->stop();
        impl_->server.reset();
    }
    drop_connections();
}

DeviceCredentials MockBridge::add_device(const std::string& client_name, ClientKind kind, ScopeSet scopes) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    Impl::Device d{"dev-" + proto::random_hex(8), proto::generate_device_secret(), client_name,
                   std::string(proto::to_string(kind)), proto::now_timestamp(), scopes};
    impl_->devices[d.id] = d;
    return {d.id, d.secret};
}

void MockBridge::emit_event(const std::string& name, json payload, std::optional<std::string> correlation_id) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->broadcast(name, std::move(payload), std::move(correlation_id));
}

void MockBridge::drop_connections() {
    std::lock_guard<std::mutex> lock(impl_->mu);
    std::vector<std::uint64_t> ids;
    for (const auto& [id, c] : impl_->conns) ids.push_back(id);
    for (auto id : ids) impl_->close_conn(id);
}

void MockBridge::set_capability(const Capability& capability) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    json j = proto::to_json(capability);
    j["granted"] = false;
    for (auto& c : impl_->caps_fixture["capabilities"])
        if (c["id"] == capability.id) {
            c = j;
            return;
        }
    impl_->caps_fixture["capabilities"].push_back(j);
}

void MockBridge::set_method_delay(const std::string& method, std::chrono::milliseconds delay) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->delays[method] = delay;
}

void MockBridge::set_provider(const ProviderInfo& provider) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->provider_id = provider.id;
    impl_->system["provider"] = {{"id", provider.id}, {"name", provider.name}, {"version", provider.version}};
}

std::optional<std::string> MockBridge::pending_pairing_code() const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (!impl_->pairing) return std::nullopt;
    return impl_->pairing->code;
}

std::size_t MockBridge::connection_count() const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->conns.size();
}

std::optional<std::uint64_t> MockBridge::on_open(Peer peer) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    std::uint64_t id = impl_->next_conn++;
    Impl::Conn c;
    c.peer = std::move(peer);
    c.server_nonce = proto::generate_nonce();
    auto& conn = impl_->conns.emplace(id, std::move(c)).first->second;
    json hello = {{"server_nonce", conn.server_nonce},
                  {"bridge_version", impl_->system.value("bridge_version", "0.0.0-mock")},
                  {"protocol_versions", json::array({std::string(proto::kProtocolVersion)})},
                  {"provider", impl_->provider_id}};
    impl_->send(conn, proto::encode(impl_->make_event("hello", hello, std::nullopt)));
    return id;
}

void MockBridge::on_message(std::uint64_t connection, const std::string& text) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->process(connection, text);
}

void MockBridge::on_close(std::uint64_t connection) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->close_conn(connection);
}

}  // namespace nova::mock
