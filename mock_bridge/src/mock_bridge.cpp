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
namespace close_code = proto::ws::close_code;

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
    // PROTOCOL.md 2: lengths count Unicode code points.
    if (!v.is_string() || v.get<std::string>().empty() || proto::utf8_length(v.get<std::string>()) > max_len)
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

// What was counted in the last `window`: at most `per_key` of one key and `total` of all.
struct WindowLimit {
    std::chrono::milliseconds window;
    std::size_t per_key, total;
    std::deque<std::pair<Clock::time_point, std::string>> counted;

    // Counts one more, or throws RATE_LIMITED with details.retry_after_ms.
    void take(const std::string& key, const char* message) {
        const auto now = Clock::now();
        while (!counted.empty() && now - counted.front().first >= window) counted.pop_front();
        std::size_t own = 0;
        auto free_at = now;
        if (counted.size() >= total) free_at = counted.front().first + window;
        for (auto it = counted.rbegin(); it != counted.rend(); ++it)
            if (it->second == key && ++own == per_key) free_at = std::max(free_at, it->first + window);
        if (free_at > now) {
            auto left = std::chrono::duration_cast<std::chrono::milliseconds>(free_at - now);
            throw Fail(ErrorCode::RateLimited, message, {{"retry_after_ms", std::max<long long>(1, left.count())}});
        }
        counted.emplace_back(now, key);
    }
};

}  // namespace

struct MockBridge::Impl {
    struct Device {
        std::string id, secret, name, kind, paired_at;
        ScopeSet scopes;
        Clock::time_point probed;               // last discovery.probe (draft 1.2)
    };
    struct Conn {
        Peer peer;
        std::string server_nonce;
        bool authed = false;
        bool login_done = false;
        bool no_rng = false;  // the hello carried the placeholder server_nonce (PROTOCOL.md 4.5)
        Clock::time_point idle_deadline;  // pre-login idle timeout (PROTOCOL.md 1)
        std::string device_id;
        ScopeSet scopes;
        proto::Digest256 key{};
        std::uint64_t last_seq = 0;
        Clock::time_point session_expiry;
        std::string session_id, started_at;
        std::vector<std::string> patterns;
        double tokens = 40;
        int in_flight = 0;  // delayed requests not answered yet
        bool login_in_flight = false;     // a delayed auth.login: later requests wait for it (PROTOCOL.md 4.3)
        std::deque<std::string> waiting;  // requests that arrived meanwhile
        Clock::time_point last_refill = Clock::now();
    };
    struct Pairing {
        std::string id, code, client_nonce, client_name, kind;
        ScopeSet scopes;
        Clock::time_point expires;
        int failures = 0;
        std::uint64_t conn = 0;  // only this connection may complete it
    };
    struct RegisterPin {  // of remoteplay.register.begin (draft 1.2, PROTOCOL.md 10.8)
        std::string device_id;
        std::uint64_t conn = 0;  // it ends with the session that began it
        Clock::time_point expires;
    };
    struct JobRec {
        proto::Job job;
        std::string method, idem_key, target;  // target: plugin id for setEnabled
        bool enable = false;
        Clock::time_point idem_expiry;
        int step = 0;
        bool cancel = false;  // jobs.cancel came: the next step ends it
    };

    MockBridgeConfig cfg;
    mutable std::mutex mu;
    std::map<std::uint64_t, Conn> conns;
    std::uint64_t next_conn = 1;
    std::map<std::string, Device> devices;
    // Draft 1.2, all of the whole console, so that a new pairing or connection does not reset them: console.notify
    // and remoteplay.register.begin calls by device, and pairing codes on the screen by address.
    WindowLimit notices{std::chrono::milliseconds(proto::kNoticeWindowMs), proto::kMaxNoticesPerDevice, proto::kMaxNoticesPerConsole, {}};
    WindowLimit screen_codes{std::chrono::milliseconds(proto::kScreenCodeWindowMs), proto::kMaxScreenCodesPerAddress,
                             proto::kMaxScreenCodesPerConsole, {}};
    WindowLimit registers{std::chrono::milliseconds(proto::kRegisterWindowMs), proto::kMaxRegistersPerDevice,
                          proto::kMaxRegistersPerConsole, {}};
    std::optional<RegisterPin> register_pin;
    std::optional<Pairing> pairing;
    std::map<std::string, JobRec> jobs;
    std::deque<std::string> job_order;  // oldest first, for the jobs.list bound (PROTOCOL.md Appendix B)
    std::size_t reserved = 0;           // connection slots held by WebSocket upgrades in progress
    std::uint64_t next_job = 1, event_seq = 0, next_session = 1;
    std::string instance = proto::random_hex(4);
    Clock::time_point started = Clock::now();
    std::map<std::string, std::chrono::milliseconds> delays;
    std::map<std::string, std::deque<Clock::time_point>> failed_logins;  // by address

    // fixtures
    json system, caps_fixture, library, plugins, profiles, telemetry, diagnostics, notifications, files, klog, discovery, disks, remoteplay;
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
        files = load_fixture(dir, "files.json", false);
        klog = load_fixture(dir, "klog.json", false);
        discovery = load_fixture(dir, "discovery.json", false);
        disks = load_fixture(dir, "disks.json", false);
        disks = disks.is_object() ? disks.value("disks", json::object()) : json::object();
        remoteplay = load_fixture(dir, "remoteplay.json", false);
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
        if (cfg.unavailable_sample)  // from a made-up newer minor: clients skip it (PROTOCOL.md 9)
            caps_fixture["capabilities"].push_back({{"id", "future.sample"}, {"supported", true}, {"available", true},
                                                    {"permission_required", "FUTURE_SCOPE"}, {"granted", false},
                                                    {"provider", provider_id}, {"platforms", json::array()},
                                                    {"limitations", {"sample state from --with-unavailable-sample"}}, {"version", "1.9"}});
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
        ensure(files, "roots");
        ensure(klog, "lines");
        ensure(remoteplay, "users");
        for (auto& l : klog["lines"])  // redaction v1 before a line is kept (PROTOCOL.md 10.2)
            if (l.is_object() && l.contains("text") && l["text"].is_string()) l["text"] = proto::redact_log_line(l["text"].get<std::string>());
        if (!discovery.is_object()) discovery = json::object();
    }

    // ---------------------------------------------------------------- files, klog (draft 1.2, PROTOCOL.md 10)

    // The root named by params.root: unknown -> NOT_FOUND, unavailable -> CAPABILITY_UNAVAILABLE.
    const json& files_root(const std::string& id) const {
        for (const auto& r : files["roots"])
            if (r.value("id", "") == id) {
                if (!r.value("available", true)) throw Fail(ErrorCode::CapabilityUnavailable, "root " + id + " is not available now");
                return r;
            }
        throw Fail(ErrorCode::NotFound, "unknown root");
    }
    static std::string files_path(const proto::Request& req) {
        auto it = req.params.find("path");
        if (it == req.params.end() || it->is_null()) return "";
        if (!it->is_string() || !proto::is_valid_files_path(it->get<std::string>()))
            throw Fail(ErrorCode::InvalidRequest, "path must be a relative path inside the root (PROTOCOL.md 10.1)");
        return it->get<std::string>();
    }
    // The entry at `path` ("" = the root). Every parent must be a directory: a symbolic link is never
    // followed, so a path through one is NOT_FOUND like a missing one.
    static json files_entry(const json& root, const std::string& path) {
        if (path.empty()) return {{"name", ""}, {"type", "dir"}};
        for (std::size_t i = path.find('/'); i != std::string::npos; i = path.find('/', i + 1)) {
            json parent = files_entry(root, path.substr(0, i));
            if (parent.value("type", "") != "dir") throw Fail(ErrorCode::NotFound, "no such path");
        }
        for (const auto& e : root["entries"])
            if (e.value("path", "") == path) {
                json out = {{"name", path.substr(path.rfind('/') == std::string::npos ? 0 : path.rfind('/') + 1)},
                            {"type", e.value("type", "other")}};
                if (e.contains("size") && out["type"] == "file") out["size"] = e["size"];
                if (e.contains("mtime")) out["mtime"] = e["mtime"];
                return out;
            }
        throw Fail(ErrorCode::NotFound, "no such path");
    }
    // PROTOCOL.md 3.1 step 10: every param is checked before the root is looked up.
    json files_list(const proto::Request& req) const {
        const std::string id = param_str(req, "root", 64), path = files_path(req);
        auto [off, lim] = page_params(req);
        const json& root = files_root(id);
        if (files_entry(root, path).value("type", "") != "dir") throw Fail(ErrorCode::NotFound, "not a directory");
        std::vector<std::string> names;
        for (const auto& e : root["entries"]) {
            std::string p = e.value("path", "");
            auto slash = p.rfind('/');
            if ((slash == std::string::npos ? std::string() : p.substr(0, slash)) == path) names.push_back(p);
        }
        std::sort(names.begin(), names.end());
        json items = json::array();
        for (const auto& n : names) items.push_back(files_entry(root, n));
        return make_page(items, off, lim);
    }
    // console.notify (draft 1.2, PROTOCOL.md 10.3): params, then the device's and the console's limits.
    json console_notify(const Conn& c, const proto::Request& req) {
        const std::string text = param_str(req, "text", proto::kMaxNoticeLength);
        auto d = devices.find(c.device_id);
        if (d == devices.end()) throw Fail(ErrorCode::Unauthenticated, "device no longer paired");
        auto shown = proto::notice_text(d->second.name, text);
        if (!shown) throw Fail(ErrorCode::InvalidRequest, "text has nothing displayable or looks private (PROTOCOL.md 10.3)");
        if (cfg.rate_limits) notices.take(c.device_id, "too many notices from this device or on this console");
        if (cfg.on_notice) cfg.on_notice(*shown);
        log("notice shown for device " + c.device_id);
        return json::object();
    }

    // discovery.probe (draft 1.2, PROTOCOL.md 10.5): every key in order, redacted here, before it leaves;
    // at most one probe per device in 10 s.
    json discovery_probe(const Conn& c) {
        auto d = devices.find(c.device_id);
        if (d == devices.end()) throw Fail(ErrorCode::Unauthenticated, "device no longer paired");
        const auto since = Clock::now() - d->second.probed;
        if (cfg.rate_limits && d->second.probed != Clock::time_point{} && since < std::chrono::seconds(10)) {
            auto left = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::seconds(10) - since);
            throw Fail(ErrorCode::RateLimited, "one probe per device in 10 s", {{"retry_after_ms", std::max<long long>(1, left.count())}});
        }
        d->second.probed = Clock::now();
        const json values = discovery.value("values", json::object());
        const json unavailable = discovery.value("unavailable", json::array());
        json items = json::array();
        for (const auto& k : proto::kDiscoveryKeys) {
            const std::string key(k.key), type(k.type);
            json item = {{"key", key}, {"status", "missing"}};
            auto v = values.find(key);
            const bool typed = v != values.end() && (type == "string"    ? v->is_string()
                                                     : type == "integer" ? v->is_number_integer()
                                                     : type == "number"  ? v->is_number()
                                                                         : v->is_boolean());
            if (std::find(unavailable.begin(), unavailable.end(), key) != unavailable.end()) item["status"] = "unavailable";
            else if (v == values.end()) item["status"] = "missing";
            else if (!typed) item["status"] = "unavailable";
            else if (key == "title.id") {
                const bool ok = proto::is_valid_title_id(v->get<std::string>());
                item["status"] = ok ? "ok" : "withheld";
                if (ok) item["value"] = *v;
            } else if (type == "string") {
                auto r = proto::redact_evidence(v->get<std::string>());
                item["status"] = r ? "ok" : "withheld";
                if (r) item["value"] = *r;
            } else {
                item["status"] = "ok";
                item["value"] = *v;
            }
            items.push_back(item);
        }
        log("discovery probe for device " + c.device_id);
        return {{"redaction", "v1"}, {"items", items}};
    }

    // storage.getSpace (draft 1.2, PROTOCOL.md 10.6). The error never repeats what was asked for.
    json storage_space(const proto::Request& req) const {
        auto it = req.params.find("disk");
        if (it == req.params.end() || !it->is_string() || !proto::is_valid_disk_name(it->get_ref<const std::string&>()))
            throw Fail(ErrorCode::InvalidRequest, "disk must be internal, external or usb0..usb7");
        auto d = disks.find(it->get<std::string>());
        const bool absent = d == disks.end();
        if (absent && *it != "internal") return {{"disk", *it}, {"available", false}};
        if (absent || d->value("fails", false)) throw Fail(ErrorCode::CapabilityUnavailable, "the disk could not be read");
        return {{"disk", *it}, {"available", true}, {"free_bytes", d->at("free_bytes")}, {"total_bytes", d->at("total_bytes")}};
    }

    // remoteplay.register.* (draft 1.2, PROTOCOL.md 10.8). The PIN is in the answer only: never in a log or a notice.
    void expire_register_pin() {
        if (register_pin && Clock::now() >= register_pin->expires) register_pin.reset();
    }
    json register_begin(std::uint64_t cid, const Conn& c) {
        auto d = devices.find(c.device_id);
        if (d == devices.end()) throw Fail(ErrorCode::Unauthenticated, "device no longer paired");
        expire_register_pin();
        if (register_pin && register_pin->device_id != c.device_id) {
            auto left = std::chrono::duration_cast<std::chrono::milliseconds>(register_pin->expires - Clock::now()).count();
            throw Fail(ErrorCode::Conflict, "another device is registering for Remote Play", {{"retry_after_ms", std::max<long long>(1, left)}});
        }
        if (cfg.rate_limits) registers.take(c.device_id, "too many Remote Play registrations from this device or on this console");
        if (cfg.on_notice) cfg.on_notice(proto::notice_text(d->second.name, "Remote Play registration started").value());
        register_pin.reset();
        if (auto it = remoteplay.find("refuses"); it != remoteplay.end())
            throw Fail(ErrorCode::BackendError, "the console gave no registration PIN", {{"console_code", *it}});
        register_pin = RegisterPin{c.device_id, cid, Clock::now() + cfg.register_ttl};
        log("Remote Play registration started by device " + c.device_id);
        const auto ttl = std::chrono::duration_cast<std::chrono::seconds>(cfg.register_ttl).count();
        return {{"pin", (proto::generate_pairing_code() + proto::generate_pairing_code()).substr(0, 8)},
                {"expires_in_s", std::max<long long>(1, ttl)}};
    }
    json register_end(const Conn& c) {
        expire_register_pin();
        if (!register_pin || register_pin->device_id != c.device_id) throw Fail(ErrorCode::NotFound, "this device has no registration PIN");
        register_pin.reset();
        return {{"registered", remoteplay.value("registered", json(nullptr))}};
    }

    // klog.read: cursor "<instance>.<seq>"; next_cursor is always present (a tail, not a page).
    json klog_read(const proto::Request& req) const {
        std::size_t limit = 50, from = 0;
        if (auto it = req.params.find("limit"); it != req.params.end()) {
            if (!it->is_number_integer() || it->get<long long>() < 1 || it->get<long long>() > (long long)proto::kMaxPageLimit)
                throw Fail(ErrorCode::InvalidRequest, "limit must be an integer in 1..200");
            limit = it->get<std::size_t>();
        }
        const std::size_t total = klog["lines"].size();
        if (auto it = req.params.find("cursor"); it != req.params.end() && !it->is_null()) {
            std::string c = it->is_string() ? it->get<std::string>() : "";
            const std::string prefix = instance + ".";
            std::string n = c.compare(0, prefix.size(), prefix) == 0 ? c.substr(prefix.size()) : "";
            if (n.empty() || n.size() > 9 || n.find_first_not_of("0123456789") != std::string::npos || std::stoul(n) > total)
                throw Fail(ErrorCode::InvalidRequest, "unknown or stale cursor: read again without one");
            from = std::stoul(n);
        }
        json items = json::array();
        std::size_t i = from;
        for (; i < total && items.size() < limit; ++i) items.push_back(klog["lines"][i]);
        return {{"items", items}, {"next_cursor", instance + "." + std::to_string(i)}, {"lost", 0}, {"redaction", "v1"}};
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

    // `result_scope`: subscribers without it get the payload without "result" (PROTOCOL.md 7).
    void broadcast(const std::string& name, json payload, std::optional<std::string> cid = std::nullopt,
                   std::optional<Scope> result_scope = std::nullopt) {
        auto e = make_event(name, std::move(payload), std::move(cid));
        auto text = proto::encode(e);
        std::string redacted = text;
        if (result_scope && e.payload.is_object() && e.payload.erase("result")) redacted = proto::encode(e);
        for (auto& [id, c] : conns) {
            if (!c.authed) continue;
            for (const auto& p : c.patterns)
                if (proto::event_pattern_matches(p, name)) {
                    send(c, !result_scope || c.scopes.has(*result_scope) ? text : redacted);
                    break;
                }
        }
    }

    // Reason tokens and codes: PROTOCOL.md 1 (1008 replay/revoked/expired/idle, 1001 shutdown).
    void close_conn(std::uint64_t id, std::uint16_t code = close_code::GoingAway, const std::string& reason = "shutdown") {
        auto it = conns.find(id);
        if (it == conns.end()) return;
        auto peer = it->second.peer;
        bool authed = it->second.authed;
        std::string dev = it->second.device_id, sid = it->second.session_id;
        conns.erase(it);
        if (pairing && pairing->conn == id) pairing.reset();  // PROTOCOL.md 4.2: the close cancels its pairing
        if (register_pin && register_pin->conn == id) register_pin.reset();  // 10.8: and its registration PIN
        if (peer.close_with) peer.close_with(code, reason);
        else peer.close();
        if (authed) {
            broadcast("session.ended", {{"session_id", sid}, {"device_id", dev}});
            broadcast("device.disconnected", {{"device_id", dev}});
        }
    }

    // PROTOCOL.md 4.3: at expiry the server says so (id null), publishes session.ended and closes.
    void expire(std::uint64_t cid, const std::string& sid) {
        auto it = conns.find(cid);
        if (it == conns.end() || !it->second.authed || it->second.session_id != sid) return;
        respond(it->second, proto::Response::failure(std::nullopt, ErrorInfo::make(ErrorCode::SessionExpired, "session expired")));
        close_conn(cid, close_code::PolicyViolation, "expired");
    }

    // PROTOCOL.md 1: a connection that has not logged in within prelogin_timeout is closed, except
    // while it owns a live pairing; the timeout restarts when that pairing ends.
    void idle_check(std::uint64_t cid) {
        auto it = conns.find(cid);
        if (it == conns.end() || it->second.login_done) return;
        auto& c = it->second;
        auto now = Clock::now();
        if (pairing && pairing->conn == cid && now < pairing->expires)
            c.idle_deadline = std::max(c.idle_deadline, pairing->expires + cfg.prelogin_timeout);
        if (now >= c.idle_deadline) return close_conn(cid, close_code::PolicyViolation, "idle");
        schedule_idle(cid, c);
    }
    void schedule_idle(std::uint64_t cid, const Conn& c) {
        auto wait = std::chrono::duration_cast<std::chrono::milliseconds>(c.idle_deadline - Clock::now());
        schedule(wait + std::chrono::milliseconds(1), [this, cid] { idle_check(cid); });
    }
    // The pairing owned by `c` ended: its pre-login timeout starts again.
    void end_pairing(std::uint64_t cid, Conn& c) {
        pairing.reset();
        c.idle_deadline = Clock::now() + cfg.prelogin_timeout;
        schedule_idle(cid, c);
    }

    std::optional<Scope> method_scope(const std::string& method) const {
        auto* mi = proto::find_method(method);
        return mi ? mi->scope : std::nullopt;
    }
    // PROTOCOL.md 7: job state is visible with READ_SYSTEM; its result only with the starting method's scope.
    json job_view(const JobRec& r, const Conn& c) const {
        json j = proto::to_json(r.job);
        auto sc = method_scope(r.method);
        if (sc && !c.scopes.has(*sc)) j.erase("result");
        return j;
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

    json start_job(const proto::Request& req, const std::string& kind, const std::string& target, bool enable,
                   std::vector<std::function<void()>>& after) {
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
        job_order.push_back(id);
        // Keep at most 100 jobs: drop the oldest finished one.
        if (jobs.size() > 100)
            for (auto it = job_order.begin(); it != job_order.end(); ++it)
                if (proto::is_terminal(jobs.at(*it).job.state)) {
                    jobs.erase(*it);
                    job_order.erase(it);
                    break;
                }
        after.push_back([this, id] { step_job(id); });  // it runs as soon as the answer is out: no client sees it wait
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
        } else if (r.cancel) {
            j.state = proto::JobState::Cancelled;
            j.phase = "cancelled";
            return broadcast("job.cancelled", proto::to_json(j), j.job_id);
        } else {
            ++r.step;
            j.progress = std::min(1.0, double(r.step) / double(std::max(1, cfg.job_steps)));
            if (r.step >= cfg.job_steps) {
                finish_job(r);
                broadcast(std::string(proto::job_event_name(j.state, false)), proto::to_json(j), j.job_id,
                          method_scope(r.method));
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
        // PROTOCOL.md 3.1 step 10 / 4.5: no secure randomness on this connection comes first.
        if (c.no_rng && m.compare(0, 5, "auth.") == 0)
            throw Fail(ErrorCode::CapabilityUnavailable, "no secure random source");
        if (m == "auth.pair.begin") return pair_begin(cid, req);
        if (m == "auth.pair.complete") return pair_complete(cid, c, req);
        if (m == "auth.login") return login(cid, c, req);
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
                // PROTOCOL.md 4.2: an id-null UNAUTHENTICATED, then the close.
                for (auto k : victims) {
                    respond(conns.at(k), proto::Response::failure(std::nullopt, ErrorInfo::make(ErrorCode::Unauthenticated, "device revoked")));
                    close_conn(k, close_code::PolicyViolation, "revoked");
                }
            });
            return {{"revoked", id}};
        }
        if (m == "system.getInfo") {
            json info = {{"bridge_version", system.value("bridge_version", "0.0.0-mock")},
                         {"protocol_version", std::string(proto::kProtocolVersion)},
                         {"platform", system.value("platform", "host")}};
            if (system.contains("bridge_release")) info["bridge_release"] = system["bridge_release"];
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
            return start_job(req, "plugins.setEnabled", id, en.get<bool>(), after);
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
        if (m == "diagnostics.getReport") return start_job(req, "diagnostics.report", "", false, after);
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
                auto sc = method_scope(it->second.method);
                if (sc && !c.scopes.has(*sc))
                    throw Fail(ErrorCode::PermissionDenied, "requires scope " + std::string(proto::to_string(*sc)));
                if (proto::is_terminal(j.state)) throw Fail(ErrorCode::Conflict, "job already finished");
                it->second.cancel = true;  // it runs: it ends later, with job.cancelled (PROTOCOL.md 7)
            }
            return job_view(it->second, c);
        }
        if (m == "files.roots") {
            json out = json::array();
            for (const auto& r : files["roots"]) {
                json o = {{"id", r.value("id", "")}, {"available", r.value("available", true)}, {"writable", false}};
                if (r.contains("free_bytes")) o["free_bytes"] = r["free_bytes"];
                out.push_back(o);
            }
            return {{"roots", out}};
        }
        if (m == "files.list") return files_list(req);
        if (m == "files.stat") {
            const std::string id = param_str(req, "root", 64), path = files_path(req);
            return files_entry(files_root(id), path);
        }
        if (m == "klog.read") return klog_read(req);
        if (m == "console.notify") return console_notify(c, req);
        if (m == "discovery.probe") return discovery_probe(c);
        if (m == "storage.getSpace") return storage_space(req);
        if (m == "remoteplay.users") return {{"users", remoteplay["users"]}};
        if (m == "remoteplay.register.begin") return register_begin(cid, c);
        if (m == "remoteplay.register.end") return register_end(c);
        if (m == "jobs.list") {
            json out = json::array();
            for (const auto& [id, r] : jobs) out.push_back(job_view(r, c));
            return {{"jobs", out}};
        }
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
        // PROTOCOL.md 4.2: cleaned at intake, so every republished name is clean too.
        std::string name = proto::display_safe(param_str(req, "client_name", 64));
        if (name.empty()) throw Fail(ErrorCode::InvalidRequest, "client_name has no printable characters");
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
        if (pairing && Clock::now() < pairing->expires) {
            auto left = std::chrono::duration_cast<std::chrono::milliseconds>(pairing->expires - Clock::now()).count();
            throw Fail(ErrorCode::Conflict, "another pairing is pending", {{"retry_after_ms", std::max<long long>(1, left)}});
        }
        // Draft 1.2: opt-in scopes (READ_FILES) are granted when named, whatever the kind.
        ScopeSet approvable = proto::default_scopes(*kind).unite(proto::opt_in_scopes());
        if (cfg.approve_privileged_scopes) approvable = approvable.unite(proto::privileged_scopes());
        // Draft 1.2 (PROTOCOL.md 10.4): a privileged request shows the code on the (simulated) screen only, and
        // entering that code is the approval.
        const ScopeSet approves = cfg.screen_approval ? requested.intersect(proto::privileged_scopes()) : ScopeSet{};
        approvable = approvable.unite(approves);
        // 10.7: with the output closed too, but a code that is there for that reason approves nothing.
        const bool on_screen = !approves.empty() || cfg.output_closed;
        if (on_screen && !cfg.on_screen_code) throw Fail(ErrorCode::CapabilityUnavailable, "no channel can show the pairing code");
        if (on_screen && cfg.rate_limits) screen_codes.take(conns.at(cid).peer.remote_address, "too many pairing codes on the screen");
        Pairing p;
        p.id = "pair-" + proto::random_hex(8);
        p.conn = cid;
        p.code = cfg.pairing_code.value_or(proto::generate_pairing_code());
        p.client_nonce = nonce;
        p.client_name = name;
        p.kind = std::string(proto::to_string(*kind));
        p.scopes = requested.intersect(approvable);
        p.expires = Clock::now() + cfg.pairing_ttl;
        // PROTOCOL.md 4.2: control and bidi characters are removed before display or logging.
        if (on_screen) cfg.on_screen_code(p.code, name, approves.to_strings());
        else if (cfg.on_pairing_code) cfg.on_pairing_code(p.code, name);
        log("pairing started for client '" + name + "' (" + p.kind + ")" + (on_screen ? ", code on the screen" : ""));
        pairing = p;
        return {{"pairing_id", p.id}, {"expires_in_ms", cfg.pairing_ttl.count()}, {"code_shown_on", on_screen ? "screen" : "output"}};
    }

    // Failed auth.login and auth.pair.complete proofs share one limit per remote address (PROTOCOL.md §4).
    std::deque<Clock::time_point>& auth_failures(const Conn& c) {
        auto& fails = failed_logins[c.peer.remote_address];
        while (!fails.empty() && Clock::now() - fails.front() > std::chrono::minutes(1)) fails.pop_front();
        if (cfg.rate_limits && fails.size() >= 5)
            throw Fail(ErrorCode::RateLimited, "too many failed authentication attempts", {{"retry_after_ms", 60000}});
        return fails;
    }

    json pair_complete(std::uint64_t cid, Conn& c, const proto::Request& req) {
        auto& fails = auth_failures(c);
        std::string id = param_str(req, "pairing_id");
        std::string proof = param_hex(req, "proof", 64);
        // Unknown, expired or another connection's pairing: NOT_FOUND, not a failed authentication (PROTOCOL.md 4.2).
        if (!pairing || pairing->id != id || pairing->conn != cid) throw Fail(ErrorCode::NotFound, "no such pending pairing");
        if (Clock::now() >= pairing->expires) {
            end_pairing(cid, c);
            throw Fail(ErrorCode::NotFound, "pairing expired");
        }
        if (!proto::constant_time_equal(proof, proto::pairing_proof(pairing->code, id, pairing->client_nonce))) {
            if (++pairing->failures >= 3) end_pairing(cid, c);
            fails.push_back(Clock::now());
            throw Fail(ErrorCode::Unauthenticated, "wrong pairing code");
        }
        Device d{"dev-" + proto::random_hex(8), proto::generate_device_secret(), pairing->client_name, pairing->kind,
                 proto::now_timestamp(), pairing->scopes, {}};
        end_pairing(cid, c);
        devices[d.id] = d;
        log("device paired: " + d.id);
        return {{"device_id", d.id}, {"device_secret", d.secret}, {"granted_scopes", d.scopes.to_strings()}};
    }

    // PROTOCOL.md 3.1 step 10: rate limit, then params, then CONFLICT, then the proof.
    json login(std::uint64_t cid, Conn& c, const proto::Request& req) {
        auto& fails = auth_failures(c);
        std::string dev_id = param_str(req, "device_id");
        std::string nonce = param_hex(req, "client_nonce", 32);
        std::string proof = param_hex(req, "proof", 64);
        if (c.login_done) throw Fail(ErrorCode::Conflict, "already logged in on this connection");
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
        schedule(cfg.session_ttl, [this, cid, sid = c.session_id] { expire(cid, sid); });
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
        // shortcut: unbounded queue; only the set_method_delay test hook can make a login wait.
        if (c.login_in_flight) return c.waiting.push_back(text);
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
                return close_conn(cid, close_code::PolicyViolation, "replay");
            }
            c.last_seq = *req.seq;
            // The expiry timer may not have fired yet: same answer, with this request's id.
            if (Clock::now() >= c.session_expiry) {
                fail(ErrorCode::SessionExpired, "session expired");
                return close_conn(cid, close_code::PolicyViolation, "expired");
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
            // Requests may complete out of order, except auth.login: it completes before any later one is checked.
            c.login_in_flight = req.method == "auth.login";
            if (req.deadline_ms && std::chrono::milliseconds(*req.deadline_ms) <= delay->second) {
                std::string id = req.id;
                schedule(std::chrono::milliseconds(*req.deadline_ms), [this, cid, id] {
                    auto ci = conns.find(cid);
                    if (ci == conns.end()) return;
                    --ci->second.in_flight;
                    respond(ci->second, proto::Response::failure(id, ErrorInfo::make(ErrorCode::DeadlineExceeded, "deadline exceeded")));
                    release_waiting(cid);
                });
                return;
            }
            proto::Request copy = req;
            schedule(delay->second, [this, cid, copy] {
                auto ci = conns.find(cid);
                if (ci == conns.end()) return;
                --ci->second.in_flight;
                execute(cid, ci->second, copy);
                release_waiting(cid);
            });
            return;
        }
        execute(cid, c, req);
    }

    // A delayed auth.login has answered: the requests that waited for it are checked now, in order.
    void release_waiting(std::uint64_t cid) {
        auto it = conns.find(cid);
        if (it == conns.end() || !it->second.login_in_flight) return;
        it->second.login_in_flight = false;
        auto waiting = std::move(it->second.waiting);
        for (const auto& text : waiting) process(cid, text);
    }

    std::uint64_t open_conn(Peer peer) {
        std::uint64_t id = next_conn++;
        Conn c;
        c.peer = std::move(peer);
        try {
            c.server_nonce = proto::generate_nonce();
        } catch (const std::runtime_error&) {
            // PROTOCOL.md 4.5: the hello is still sent, with a placeholder; auth.* answer CAPABILITY_UNAVAILABLE.
            c.server_nonce = std::string(32, '0');
            c.no_rng = true;
        }
        c.idle_deadline = Clock::now() + cfg.prelogin_timeout;
        auto& conn = conns.emplace(id, std::move(c)).first->second;
        schedule_idle(id, conn);
        json hello = {{"server_nonce", conn.server_nonce},
                      {"bridge_version", system.value("bridge_version", "0.0.0-mock")},
                      {"protocol_versions", json::array({std::string(proto::kProtocolVersion)})},
                      {"provider", provider_id}};
        if (system.contains("bridge_release")) hello["bridge_release"] = system["bridge_release"];
        send(conn, proto::encode(make_event("hello", hello, std::nullopt)));
        return id;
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
    detail::WsServer::Slots slots;
    slots.reserve = [this] {
        std::lock_guard<std::mutex> lock(impl_->mu);
        if (impl_->conns.size() + impl_->reserved >= impl_->cfg.max_connections) return false;
        ++impl_->reserved;
        return true;
    };
    slots.release = [this] {
        std::lock_guard<std::mutex> lock(impl_->mu);
        --impl_->reserved;
    };
    slots.open = [this](Peer peer) -> std::optional<std::uint64_t> {
        std::lock_guard<std::mutex> lock(impl_->mu);
        --impl_->reserved;
        return impl_->open_conn(std::move(peer));
    };
    impl_->server = std::make_unique<detail::WsServer>(*this, std::move(slots));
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
                   std::string(proto::to_string(kind)), proto::now_timestamp(), scopes, {}};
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

void MockBridge::set_disks(json disks) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->disks = std::move(disks);
}

void MockBridge::set_remoteplay(json remoteplay) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->remoteplay = std::move(remoteplay);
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
    if (impl_->conns.size() + impl_->reserved >= impl_->cfg.max_connections) return std::nullopt;
    return impl_->open_conn(std::move(peer));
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
