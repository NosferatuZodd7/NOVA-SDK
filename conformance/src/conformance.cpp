// SPDX-License-Identifier: Apache-2.0
#include "conformance.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <memory>
#include <set>
#include <thread>

#include "nova/nova_provider.hpp"
#include "nova/protocol.hpp"
#include "socket_util.hpp"

namespace nova::conformance {

namespace proto = nova::protocol;
namespace ws = nova::protocol::ws;
namespace net = nova::detail;
using nlohmann::json;
using Clock = std::chrono::steady_clock;
using ms = std::chrono::milliseconds;

const char* to_string(Status s) {
    switch (s) {
        case Status::Pass: return "PASS";
        case Status::Fail: return "FAIL";
        case Status::Skip: return "SKIP";
    }
    return "?";
}

std::string parse_url(const std::string& url, Options& o) {
    const std::string scheme = "ws://";
    if (url.rfind("wss://", 0) == 0) return "wss:// is not supported: protocol v1 has no TLS";
    if (url.rfind(scheme, 0) != 0) return "URL must start with ws://";
    std::string rest = url.substr(scheme.size());
    auto slash = rest.find('/');
    std::string hostport = rest.substr(0, slash);
    o.path = slash == std::string::npos ? "/nova/v1" : rest.substr(slash);
    std::string port;
    if (!hostport.empty() && hostport.front() == '[') {  // [IPv6]:port
        auto close = hostport.find(']');
        if (close == std::string::npos) return "malformed IPv6 host";
        o.host = hostport.substr(1, close - 1);
        if (close + 1 < hostport.size()) {
            if (hostport[close + 1] != ':') return "malformed host:port";
            port = hostport.substr(close + 2);
        }
    } else {
        auto colon = hostport.rfind(':');
        o.host = hostport.substr(0, colon);
        if (colon != std::string::npos) port = hostport.substr(colon + 1);
    }
    if (o.host.empty()) return "missing host";
    if (!port.empty()) {
        if (port.size() > 5 || port.find_first_not_of("0123456789") != std::string::npos) return "invalid port";
        long p = std::stol(port);
        if (p < 1 || p > 65535) return "invalid port";
        o.port = static_cast<std::uint16_t>(p);
    }
    return {};
}

extern const char* const kCryptoVectorsJson;  // crypto_vectors.cpp, generated from protocol/testvectors

namespace {

// The published vectors: this tool's proofs, session keys and MAC checks must agree with them, or its
// verdicts on a Bridge mean nothing. Returns the first disagreement, or empty.
std::string check_crypto_vectors(std::size_t& cases) {
    json v = json::parse(kCryptoVectorsJson, nullptr, false);
    if (!v.is_object()) return "the embedded file is not valid JSON";
    auto str = [](const json& c, const char* k) { return c.value(k, std::string()); };
    for (const auto& c : v.value("pairing_proof", json::array())) {
        ++cases;
        if (proto::pairing_proof(str(c, "code"), str(c, "pairing_id"), str(c, "client_nonce")) != str(c, "proof"))
            return str(c, "name") + ": pairing proof";
    }
    for (const auto& c : v.value("login", json::array())) {
        ++cases;
        const std::string secret = str(c, "device_secret");
        auto sk = proto::derive_session_key(secret, str(c, "server_nonce"), str(c, "client_nonce"));
        if (proto::login_proof(secret, str(c, "server_nonce"), str(c, "client_nonce")).value_or("") != str(c, "proof"))
            return str(c, "name") + ": login proof";
        if (!sk || proto::to_hex(*sk) != str(c, "session_key")) return str(c, "name") + ": session_key";
        proto::Bytes ascii_key(secret.begin(), secret.end());
        if (proto::to_hex(proto::hmac_sha256(ascii_key, str(c, "proof_message"))) != str(c, "wrong_proof_if_key_is_ascii_hex"))
            return str(c, "name") + ": wrong_proof_if_key_is_ascii_hex";
    }
    for (const auto& c : v.value("request_mac", json::array())) {
        ++cases;
        auto sk = proto::derive_session_key(str(c, "device_secret"), str(c, "server_nonce"), str(c, "client_nonce"));
        const std::string wire = str(c, "wire");
        const bool valid = c.value("valid", false);
        if (!sk || proto::to_hex(*sk) != str(c, "session_key")) return str(c, "name") + ": session_key";
        if (valid && proto::compute_mac(*sk, str(c, "mac_input")).value_or("") != wire) return str(c, "name") + ": mac";
        json top = json::parse(wire, nullptr, false);
        std::string mac = top.is_object() && top.contains("mac") && top["mac"].is_string() ? top["mac"].get<std::string>() : "";
        if (proto::verify_mac(*sk, wire, mac) != valid) return str(c, "name") + ": receiver verdict";
    }
    return cases ? "" : "no cases";
}

// PROTOCOL.md 4.3: absent (it is optional), or X.Y.Z, X.Y.Z-dev.N or X.Y.Z-local.
constexpr const char* kBadRelease = "bridge_release is not X.Y.Z, X.Y.Z-dev.N or X.Y.Z-local (PROTOCOL.md 4.3)";
bool bridge_release_ok(const json& object) {
    auto it = object.find("bridge_release");
    if (it == object.end()) return true;
    if (!it->is_string()) return false;
    const std::string s = it->get<std::string>();
    std::size_t i = 0;
    auto number = [&](std::size_t max_digits) {
        const std::size_t from = i;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
        return i > from && i - from <= max_digits && (s[from] != '0' || i == from + 1);
    };
    auto text = [&](const std::string& t) {
        if (s.compare(i, t.size(), t) != 0) return false;
        i += t.size();
        return true;
    };
    if (!number(5) || !text(".") || !number(5) || !text(".") || !number(5)) return false;
    if (i == s.size() || s.substr(i) == "-local") return true;
    return text("-dev.") && s.compare(i, 1, "0") != 0 && number(9) && i == s.size();
}

// ------------------------------------------------------------------ raw WebSocket client

class Conn {
public:
    enum class Kind { Text, Closed, Timeout };

    ~Conn() {
        net::shutdown_socket(fd_);
        net::close_socket(fd_);
    }

    // `extra_headers`: complete "Name: value\r\n" lines added to the upgrade request.
    bool open(const Options& o, ms timeout, std::string& err, const std::string& path_override = {},
              const std::string& extra_headers = {}) {
        fd_ = net::tcp_connect(o.host, o.port, int(timeout.count()), err);
        if (fd_ < 0) return false;
        key_ = ws::make_client_key();
        std::string req = ws::make_upgrade_request(o.host, o.port, path_override.empty() ? o.path : path_override, key_);
        req.insert(req.size() - 2, extra_headers);
        if (!net::send_all(fd_, req.data(), req.size())) { err = "send failed"; return false; }
        std::string buf;
        auto deadline = Clock::now() + timeout;
        char tmp[4096];
        for (;;) {
            std::size_t consumed = 0;
            auto st = ws::parse_upgrade_response(buf, key_, consumed, err);
            if (st == ws::ParseStatus::Ok) {
                dec_.feed(buf.data() + consumed, buf.size() - consumed);
                return true;
            }
            if (st == ws::ParseStatus::Invalid) {
                http_head_ = buf.substr(0, buf.find("\r\n\r\n"));
                for (auto& ch : http_head_) ch = char(std::tolower(static_cast<unsigned char>(ch)));
                if (http_head_.compare(0, 9, "http/1.1 ") == 0) http_status_ = std::atoi(http_head_.c_str() + 9);
                return false;
            }
            int left = int(std::chrono::duration_cast<ms>(deadline - Clock::now()).count());
            if (left <= 0 || net::wait_readable(fd_, left) != net::WaitResult::Ready) { err = "handshake timeout"; return false; }
            long n = net::recv_some(fd_, tmp, sizeof tmp);
            if (n <= 0) { err = "closed during handshake"; return false; }
            buf.append(tmp, std::size_t(n));
        }
    }

    bool send_text(const std::string& text) { return send_bytes(ws::encode_message(ws::Role::Client, ws::Opcode::Text, text)); }
    bool send_bytes(const std::string& bytes) { return !closed_ && net::send_all(fd_, bytes.data(), bytes.size()); }

    Kind recv(std::string& out, ms timeout) {
        auto deadline = Clock::now() + timeout;
        char tmp[16384];
        for (;;) {
            ws::Message m;
            auto st = dec_.next(m);
            if (st == ws::Decoder::Status::Error) { mark_closed(0); return Kind::Closed; }
            if (st == ws::Decoder::Status::Message) {
                switch (m.opcode) {
                    case ws::Opcode::Text: out = std::move(m.payload); return Kind::Text;
                    case ws::Opcode::Ping: send_bytes(ws::encode_message(ws::Role::Client, ws::Opcode::Pong, m.payload)); continue;
                    case ws::Opcode::Pong: ++pongs_; continue;
                    case ws::Opcode::Close:
                        close_reason_ = m.close_reason;
                        mark_closed(m.close_code);
                        return Kind::Closed;
                    default: continue;
                }
            }
            if (closed_) return Kind::Closed;
            int left = int(std::chrono::duration_cast<ms>(deadline - Clock::now()).count());
            if (left <= 0) return Kind::Timeout;
            auto w = net::wait_readable(fd_, left);
            if (w == net::WaitResult::Timeout) return Kind::Timeout;
            long n = w == net::WaitResult::Ready ? net::recv_some(fd_, tmp, sizeof tmp) : -1;
            if (n <= 0) { mark_closed(1006); return Kind::Closed; }
            dec_.feed(tmp, std::size_t(n));
        }
    }

    std::uint16_t close_code() const { return close_code_; }
    const std::string& close_reason() const { return close_reason_; }
    int http_status() const { return http_status_; }  // a refused upgrade's status, else 0
    bool http_header(const std::string& lower_name) const {
        return http_head_.find("\r\n" + lower_name + ":") != std::string::npos;
    }
    bool closed() const { return closed_; }
    int pongs() const { return pongs_; }

private:
    void mark_closed(std::uint16_t code) {
        if (!closed_ && code != 1006 && code != 0) {
            auto f = ws::encode_close(ws::Role::Client, ws::close_code::Normal);
            net::send_all(fd_, f.data(), f.size());
        }
        closed_ = true;
        if (close_code_ == 0) close_code_ = code;
        net::shutdown_socket(fd_);
    }

    int fd_ = -1;
    std::string key_;
    int http_status_ = 0;
    std::string http_head_;  // lower-case
    ws::Decoder dec_{ws::Role::Client};
    bool closed_ = false;
    std::uint16_t close_code_ = 0;
    std::string close_reason_;
    int pongs_ = 0;
};

// ------------------------------------------------------------------ sessions

struct Reply {
    enum Kind { Response, Closed, Timeout, Unsent } kind = Timeout;
    proto::Response resp;  // valid for Kind::Response
    json raw;
    std::uint16_t close_code = 0;

    bool ok() const { return kind == Response && resp.ok; }
    bool is_error(proto::ErrorCode c) const { return kind == Response && !resp.ok && resp.error.code == c; }
    bool rate_limited_with_retry_after() const {
        return is_error(proto::ErrorCode::RateLimited) && resp.error.details.contains("retry_after_ms") &&
               resp.error.details["retry_after_ms"].is_number_integer();
    }
    std::string describe() const {
        switch (kind) {
            case Response:
                return resp.ok ? std::string("success")
                               : std::string(proto::to_string(resp.error.code)) + " (" + resp.error.message + ")";
            case Closed: return "connection closed (code " + std::to_string(close_code) + ")";
            case Timeout: return "no response (timeout)";
            case Unsent: return "send failed";
        }
        return "?";
    }
};

struct Session {
    Conn conn;
    json hello;
    std::string server_nonce;
    std::optional<proto::Digest256> key;
    std::uint64_t seq = 0;
    std::uint64_t next_id = 1;
    std::vector<proto::Event> events;
    std::optional<std::uint64_t> last_event_seq;
};

struct Credentials {
    std::string device_id, device_secret;
    proto::ScopeSet granted;
};

// Placeholder params for probe calls; targets never exist, so a wrongly
// accepted call has nothing to modify.
json probe_params(std::string_view method) {
    const std::string ghost = "conformance-nonexistent";
    if (method == "auth.devices.revoke") return {{"device_id", ghost}};
    if (method == "jobs.get" || method == "jobs.cancel") return {{"job_id", ghost}};
    if (method == "plugins.setEnabled") return {{"id", ghost}, {"enabled", false}};
    if (method == "events.subscribe" || method == "events.unsubscribe") return {{"events", {"job.*"}}};
    for (const char* m : {"plugins.getInfo", "plugins.getHealth", "profiles.get", "profiles.apply", "notifications.acknowledge"})
        if (method == m) return {{"id", ghost}};
    return json::object();
}

class Runner {
public:
    explicit Runner(const Options& o) : o_(o) {}

    std::vector<CheckResult> run() {
        std::size_t cases = 0;
        auto why = check_crypto_vectors(cases);
        expect("selftest.crypto_vectors", why.empty(), "disagrees with protocol/testvectors/crypto-v1.json: " + why,
               std::to_string(cases) + " published cases");
        transport_and_hello();
        // PROTOCOL.md 1: watched on its own thread so the 30 s wait overlaps the other checks.
        std::thread idle;
        std::string idle_why;
        if (o_.limits && !fatal_) idle = std::thread([&] { idle_why = idle_timeout(); });
        version_and_errors();
        auto creds = pairing();
        // Draft 1.2: a second device with the opt-in and privileged scopes, paired before pairing_slot() starts
        // pairings whose codes are never used.
        auto draft = creds ? pair_draft_device() : std::nullopt;
        if (creds) approval_grant_check(draft);
        pairing_slot();
        std::unique_ptr<Session> s;
        if (creds) {
            s = login_checks(*creds);
            if (s) {
                integrity(*creds);
                capabilities_and_scopes(*s, *creds);
                jobs_and_events(*s, *creds);
                files_checks(*s, draft);
                klog_checks(*s, draft);
                notify_checks(*s, draft);
                discovery_checks(*s, draft);
                space_checks(*s);
                remoteplay_checks(*s, draft);
            }
            revoke_draft(draft);
        } else {
            for (const char* id : {"login.wrong_proof", "login.foreign_nonce", "login.ok", "system.info_full",
                                   "mac.valid_request", "seq.gap_accepted", "mac.nested_in_params", "mac.missing",
                                   "mac.tampered", "mac.not_last", "login.pipelined_signed", "login.check_order",
                                   "seq.replay", "seq.non_increasing", "capabilities.manifest", "scope.denied",
                                   "jobs.lifecycle", "events.subscribe", "events.subscribe_result",
                                   "events.subscription_limit", "files.check_order", "klog.check_order",
                                   "notify.check_order", "space.params"})
                add(id, Status::Skip, "no device credentials (pairing did not complete)");
        }
        provider_checks(creds);
        if (o_.limits) limits_connections(s && !s->conn.closed() ? 1 : 0);
        if (o_.limits) limits_traffic();
        if (creds) session_expiry(*creds);
        else add("session.expiry", Status::Skip, "no device credentials");
        // These add failed logins (re-login after revoke) or must not add any (unknown pairing ids); a Bridge
        // that counts them wrongly blocks logins, so they run after every check that needs a new login.
        if (creds) revoke_self(s.get(), *creds);
        unknown_pairing_ids();
        if (o_.limits) limits_auth(creds);
        if (idle.joinable()) {
            idle.join();
            expect("limits.idle_timeout", idle_why.empty(), idle_why,
                   "a connection that never logged in was closed after about 30 s with 1008 \"idle\", no error first");
        }
        global_checks();
        return results_;
    }

private:
    // ------------------------------------------------------------ plumbing

    void add(const std::string& id, Status st, const std::string& detail = {}) {
        results_.push_back({id, st, detail});
        if (o_.on_result) o_.on_result(results_.back());
    }
    void expect(const std::string& id, bool ok, const std::string& detail_if_fail, const std::string& detail_if_ok = {}) {
        add(id, ok ? Status::Pass : Status::Fail, ok ? detail_if_ok : detail_if_fail);
    }
    void expect_error(const std::string& id, const Reply& r, proto::ErrorCode code, const std::string& extra = {}) {
        expect(id, r.is_error(code), "expected " + std::string(proto::to_string(code)) + ", got " + r.describe() + extra);
    }

    std::unique_ptr<Session> open(std::string* err_out = nullptr) {
        auto s = std::make_unique<Session>();
        std::string err;
        if (!s->conn.open(o_, o_.timeout, err)) {
            if (err_out) *err_out = err;
            return nullptr;
        }
        std::string text;
        if (s->conn.recv(text, o_.timeout) != Conn::Kind::Text) {
            if (err_out) *err_out = "no hello event";
            return nullptr;
        }
        observe(*s, text);
        s->hello = json::parse(text, nullptr, false);
        if (s->hello.is_object() && s->hello.value("event", "") == "hello" && s->hello.contains("payload") &&
            s->hello["payload"].is_object())
            s->server_nonce = s->hello["payload"].value("server_nonce", "");
        return s;
    }

    // Validates every server message; records events.
    void observe(Session& s, const std::string& text) {
        auto d = proto::decode_server_message(text);
        if (!d) {
            violations_.push_back("undecodable server message (" + d.error.message + "): " + text.substr(0, 160));
            return;
        }
        if (auto* e = std::get_if<proto::Event>(&*d.value)) {
            if (s.last_event_seq && e->seq <= *s.last_event_seq)
                seq_violations_.push_back(e->event + " seq " + std::to_string(e->seq) + " after " +
                                          std::to_string(*s.last_event_seq));
            s.last_event_seq = e->seq;
            if (e->event.rfind("job.", 0) == 0 && !proto::job_from_json(e->payload))
                violations_.push_back(e->event + " payload is not a valid job object");
            s.events.push_back(*e);
        } else {
            const auto& r = std::get<proto::Response>(*d.value);
            if (!r.ok && proto::is_wire_code(r.error.code) && r.error.retryable != proto::default_retryable(r.error.code))
                retry_violations_.insert(std::string(proto::to_string(r.error.code)) + " retryable=" +
                                         (r.error.retryable ? "true" : "false"));
            if (!r.ok) ++errors_seen_;
        }
    }

    // Sends `text` and waits for the response with `id` (nullopt: "id":null).
    Reply send_wait(Session& s, const std::string& text, const std::optional<std::string>& id) {
        Reply r;
        if (!s.conn.send_text(text)) {
            r.kind = Reply::Unsent;
            return r;
        }
        return wait_for(s, id);
    }

    Reply wait_for(Session& s, const std::optional<std::string>& id, std::optional<ms> timeout = std::nullopt) {
        Reply r;
        auto deadline = Clock::now() + timeout.value_or(o_.timeout);
        for (;;) {
            auto left = std::chrono::duration_cast<ms>(deadline - Clock::now());
            if (left.count() <= 0) { r.kind = Reply::Timeout; return r; }
            std::string text;
            auto k = s.conn.recv(text, left);
            if (k == Conn::Kind::Closed) { r.kind = Reply::Closed; r.close_code = s.conn.close_code(); return r; }
            if (k == Conn::Kind::Timeout) { r.kind = Reply::Timeout; return r; }
            observe(s, text);
            auto d = proto::decode_server_message(text);
            if (!d) continue;
            auto* resp = std::get_if<proto::Response>(&*d.value);
            if (!resp || resp->id != id) continue;
            r.kind = Reply::Response;
            r.resp = *resp;
            r.raw = json::parse(text, nullptr, false);
            return r;
        }
    }

    std::string build(Session& s, proto::Request req, bool sign = true) {
        if (req.id.empty()) req.id = "k-" + std::to_string(s.next_id++);
        if (s.key && sign) return proto::sign_request(req, ++s.seq, *s.key);
        return proto::encode(req);
    }

    Reply call(Session& s, const std::string& method, json params = json::object(),
               std::optional<std::string> idempotency_key = std::nullopt) {
        proto::Request req;
        req.id = "k-" + std::to_string(s.next_id++);
        req.method = method;
        req.params = std::move(params);
        req.idempotency_key = std::move(idempotency_key);
        std::string id = req.id;
        return send_wait(s, build(s, req), id);
    }

    std::optional<proto::Digest256> do_login(Session& s, const Credentials& c, Reply* out = nullptr) {
        std::string cn = proto::generate_nonce();
        auto proof = proto::login_proof(c.device_secret, s.server_nonce, cn);
        if (!proof) return std::nullopt;
        auto r = call(s, "auth.login", {{"device_id", c.device_id}, {"client_nonce", cn}, {"proof", *proof}});
        if (out) *out = r;
        if (!r.ok()) return std::nullopt;
        s.key = proto::derive_session_key(c.device_secret, s.server_nonce, cn);
        s.seq = 0;
        return s.key;
    }

    std::unique_ptr<Session> logged_in(const Credentials& c, std::string* why = nullptr) {
        std::string err;
        auto s = open(&err);
        Reply r;
        if (!s) {
            if (why) *why = "connect: " + err;
            return nullptr;
        }
        if (!do_login(*s, c, &r)) {
            if (why) *why = "login failed: " + r.describe();
            return nullptr;
        }
        return s;
    }

    // ------------------------------------------------------------ checks

    void transport_and_hello() {
        std::string err;
        auto s = std::make_unique<Session>();
        if (!s->conn.open(o_, o_.timeout, err)) {
            add("transport.upgrade", Status::Fail, err);
            fatal_ = true;
            return;
        }
        add("transport.upgrade", Status::Pass);
        std::string text;
        auto k = s->conn.recv(text, o_.timeout);
        json h = k == Conn::Kind::Text ? json::parse(text, nullptr, false) : json();
        expect("hello.first_message", h.is_object() && h.value("type", "") == "event" && h.value("event", "") == "hello",
               k == Conn::Kind::Text ? "first message is not a hello event: " + text.substr(0, 120)
                                     : "no message after the upgrade");
        if (!h.is_object()) return;
        observe(*s, text);
        auto ev = proto::event_from_json(h);
        std::string why;
        if (!ev) why = ev.error.message;
        else if (!proto::parse_version_major(h.value("version", "")) || *proto::parse_version_major(h["version"].get<std::string>()) != 1)
            why = "version is not 1.x";
        else if (!proto::parse_version_major(ev.value->schema)) why = "schema is not major.minor";
        else if (ev.value->ts.size() < 20 || ev.value->ts.back() != 'Z' || ev.value->ts[10] != 'T') why = "ts is not ISO-8601 UTC";
        expect("hello.envelope", why.empty(), why);

        const json p = h.value("payload", json::object());
        why.clear();
        if (!proto::is_lower_hex(p.value("server_nonce", ""), 32)) why = "server_nonce is not 32 lowercase hex";
        else if (!p.contains("bridge_version") || !p["bridge_version"].is_string()) why = "bridge_version missing";
        else if (!bridge_release_ok(p)) why = kBadRelease;
        else if (!p.contains("provider") || !p["provider"].is_string()) why = "provider missing";
        else if (!p.contains("protocol_versions") || !p["protocol_versions"].is_array() ||
                 std::none_of(p["protocol_versions"].begin(), p["protocol_versions"].end(), [](const json& v) {
                     return v.is_string() && proto::parse_version_major(v.get<std::string>()) == 1;
                 }))
            why = "protocol_versions does not list a 1.x version";
        expect("hello.payload", why.empty(), why);

        auto s2 = open();
        expect("hello.nonce_fresh", s2 && !s2->server_nonce.empty() && s2->server_nonce != p.value("server_nonce", ""),
               "two connections received the same server_nonce (or no second hello)");

        // PROTOCOL.md 1: v1 has no browser clients; a handshake with an Origin header is refused with 403.
        Conn web;
        bool upgraded = web.open(o_, o_.timeout, err, {}, "Origin: http://192.0.2.1\r\n");
        expect("transport.origin_refused", !upgraded && web.http_status() == 403,
               upgraded ? "upgrade with an Origin header was accepted"
                        : "expected HTTP 403, got " + (web.http_status() ? std::to_string(web.http_status()) : err));

        s->conn.send_bytes(ws::encode_frame(ws::Opcode::Ping, "nova", true, ws::MaskKey{1, 2, 3, 4}));
        s->conn.recv(text, ms(1000));  // pongs are consumed inside recv
        expect("transport.ping_pong", s->conn.pongs() > 0, "no pong for a ping (RFC 6455 5.5.2)");
    }

    void version_and_errors() {
        if (fatal_) return;
        auto s = open();
        if (!s) return;
        auto raw = [&](const std::string& text, const std::optional<std::string>& id) { return send_wait(*s, text, id); };
        const std::string hdr = R"({"protocol":"nova.bridge",)";

        auto r = raw(hdr + R"("version":"1.9","id":"v-minor","method":"system.getInfo","params":{}})", "v-minor");
        expect("version.minor_accepted", r.ok(), "a 1.x minor must be accepted, got " + r.describe());

        r = raw(hdr + R"("version":"2.0","id":"v-major","method":"system.getInfo","params":{}})", "v-major");
        expect_error("version.unsupported_major", r, proto::ErrorCode::UnsupportedVersion);

        r = raw("{garbage", std::nullopt);
        expect("errors.malformed_json", r.is_error(proto::ErrorCode::InvalidRequest),
               "expected INVALID_REQUEST with \"id\":null, got " + r.describe());

        r = raw(hdr + R"("version":"1.0","id":"e-env","params":{}})", "e-env");
        auto r2 = raw(hdr + R"("version":"1.0","id":"e-params","method":"system.getInfo","params":[1]})", "e-params");
        expect("errors.invalid_envelope",
               r.is_error(proto::ErrorCode::InvalidRequest) && r2.is_error(proto::ErrorCode::InvalidRequest),
               "missing method -> " + r.describe() + "; params not an object -> " + r2.describe());

        r = call(*s, "nosuch.method");
        expect_error("errors.unknown_method", r, proto::ErrorCode::MethodNotFound);

        r = call(*s, "system.getStatus");
        auto r3 = call(*s, "events.subscribe", {{"events", {"job.*"}}});
        expect("errors.unauthenticated",
               r.is_error(proto::ErrorCode::Unauthenticated) && r3.is_error(proto::ErrorCode::Unauthenticated),
               "pre-login system.getStatus -> " + r.describe() + "; events.subscribe -> " + r3.describe());

        r = call(*s, "system.getInfo");
        std::string why;
        if (!r.ok()) why = r.describe();
        else if (!r.resp.result.is_object() || !r.resp.result.contains("bridge_version") ||
                 !r.resp.result.contains("protocol_version") || !r.resp.result.contains("platform"))
            why = "missing bridge_version/protocol_version/platform";
        else if (!bridge_release_ok(r.resp.result)) why = kBadRelease;
        else if (r.resp.result.contains("firmware") || r.resp.result.contains("provider"))
            why = "pre-login result must not include firmware/provider";
        expect("system.info_prelogin_reduced", why.empty(), why);

        // Oversized single frame (limit 256 KiB): close 1009 or PAYLOAD_TOO_LARGE.
        auto big = open();
        if (!big) return;
        std::string pad(proto::kMaxMessageBytes + 4096, 'x');
        r = send_wait(*big, hdr + R"("version":"1.0","id":"big","method":"system.getInfo","params":{"pad":")" + pad + "\"}}", "big");
        bool ok = (r.kind == Reply::Closed && r.close_code == ws::close_code::MessageTooBig) ||
                  r.is_error(proto::ErrorCode::PayloadTooLarge);
        expect("errors.oversized", ok, "expected close 1009 or PAYLOAD_TOO_LARGE, got " + r.describe(),
               r.kind == Reply::Closed ? "closed with 1009" : "PAYLOAD_TOO_LARGE");
    }

    // auth.pair.begin. A Bridge that shows its codes on a screen limits them per minute (PROTOCOL.md 10.7): wait that
    // out once, so that the other checks still run, and go on with a new connection (this one ends as idle after 30 s).
    Reply pair_begin(std::unique_ptr<Session>& s, const json& params) {
        auto r = call(*s, "auth.pair.begin", params);
        if (!r.rate_limited_with_retry_after()) return r;
        std::this_thread::sleep_for(ms(std::clamp<long long>(r.resp.error.details["retry_after_ms"].get<long long>(), 0, 60'000) + 50));
        auto fresh = open();
        if (!fresh) return r;
        s = std::move(fresh);
        return call(*s, "auth.pair.begin", params);
    }

    std::optional<Credentials> pairing() {
        if (fatal_) return std::nullopt;
        auto s = open();
        if (!s) return std::nullopt;
        // Revoking itself needs no ADMIN_OPERATIONS (PROTOCOL.md 4.2), so --revoke-self asks for nothing extra.
        auto requested = proto::default_scopes(proto::ClientKind::Desktop);
        std::string cn = proto::generate_nonce();
        auto begin = [&](json scopes) {
            return pair_begin(s, {{"client_name", "nova-conformance"}, {"client_kind", "desktop"},
                                  {"requested_scopes", std::move(scopes)}, {"client_nonce", cn}});
        };
        // A scope name from a newer minor is ignored, not an error (PROTOCOL.md 4.1).
        json with_unknown = requested.to_strings();
        with_unknown.push_back("CONFORMANCE_FUTURE_SCOPE");
        auto r = begin(with_unknown);
        expect("pairing.unknown_scope_ignored", !r.is_error(proto::ErrorCode::InvalidRequest),
               "an unknown name in requested_scopes was rejected: " + r.describe());
        if (r.is_error(proto::ErrorCode::InvalidRequest)) r = begin(requested.to_strings());
        std::string pairing_id;
        if (r.ok() && r.resp.result.is_object() && r.resp.result.value("pairing_id", "") != "" &&
            r.resp.result.contains("expires_in_ms") && r.resp.result["expires_in_ms"].is_number_integer() &&
            r.resp.result["expires_in_ms"].get<long long>() > 0)
            pairing_id = r.resp.result["pairing_id"].get<std::string>();
        expect("pairing.begin", !pairing_id.empty(), "expected {pairing_id, expires_in_ms>0}, got " + r.describe() +
                                                         (r.ok() ? " " + r.resp.result.dump() : ""));
        if (pairing_id.empty()) return std::nullopt;

        if (auto other = open()) {
            auto r2 = call(*other, "auth.pair.begin",
                           {{"client_name", "nova-conformance-2"}, {"client_kind", "tv"},
                            {"requested_scopes", json::array()}, {"client_nonce", proto::generate_nonce()}});
            // PROTOCOL.md 4.2: CONFLICT with details.retry_after_ms (the pending pairing's remaining lifetime).
            const json d = r2.is_error(proto::ErrorCode::Conflict) ? r2.resp.error.details : json::object();
            expect("pairing.single_pending",
                   d.contains("retry_after_ms") && d["retry_after_ms"].is_number_integer() && d["retry_after_ms"].get<long long>() > 0,
                   r2.is_error(proto::ErrorCode::Conflict) ? "CONFLICT without a positive integer details.retry_after_ms"
                                                           : "expected CONFLICT, got " + r2.describe());
            // A live pairing_id is unknown on any other connection (PROTOCOL.md 4.2). A wrong proof keeps this
            // harmless if the Bridge accepts it anyway (one failed attempt; three cancel the pairing).
            r2 = call(*other, "auth.pair.complete", {{"pairing_id", pairing_id}, {"proof", std::string(64, '0')}});
            expect_error("pairing.other_connection", r2, proto::ErrorCode::NotFound);
        }

        r = call(*s, "auth.pair.complete", {{"pairing_id", pairing_id}, {"proof", std::string(64, '0')}});
        expect_error("pairing.wrong_proof", r, proto::ErrorCode::Unauthenticated);

        auto code = o_.get_pairing_code ? o_.get_pairing_code() : std::nullopt;
        if (!code) {
            add("pairing.complete", Status::Skip, "no pairing code available");
            return std::nullopt;
        }
        r = call(*s, "auth.pair.complete",
                 {{"pairing_id", pairing_id}, {"proof", proto::pairing_proof(*code, pairing_id, cn)}});
        Credentials c;
        std::string why;
        if (!r.ok()) {
            why = r.describe();
        } else {
            const json& res = r.resp.result;
            c.device_id = res.value("device_id", "");
            c.device_secret = res.value("device_secret", "");
            std::vector<std::string> names;
            if (res.contains("granted_scopes") && res["granted_scopes"].is_array())
                for (const auto& n : res["granted_scopes"]) names.push_back(n.is_string() ? n.get<std::string>() : "?");
            auto granted = proto::ScopeSet::from_strings(names);
            if (c.device_id.empty()) why = "device_id missing";
            else if (!proto::is_lower_hex(c.device_secret, 64)) why = "device_secret is not 64 lowercase hex";
            else if (!granted) why = "granted_scopes missing or contains unknown scopes";
            else if (!requested.contains(*granted)) why = "granted more scopes than requested";
            else c.granted = *granted;
        }
        expect("pairing.complete", why.empty(), why);
        if (!why.empty()) return std::nullopt;
        return c;
    }

    std::unique_ptr<Session> login_checks(const Credentials& c) {
        auto a = open(), b = open();
        if (!a || !b) return nullptr;
        std::string cn = proto::generate_nonce();
        auto r = call(*a, "auth.login", {{"device_id", c.device_id}, {"client_nonce", cn}, {"proof", std::string(64, 'f')}});
        expect_error("login.wrong_proof", r, proto::ErrorCode::Unauthenticated);
        // A proof computed for another connection's server_nonce must not work here.
        auto foreign = *proto::login_proof(c.device_secret, a->server_nonce, cn);
        r = call(*b, "auth.login", {{"device_id", c.device_id}, {"client_nonce", cn}, {"proof", foreign}});
        expect_error("login.foreign_nonce", r, proto::ErrorCode::Unauthenticated);

        auto s = open();
        if (!s) return nullptr;
        if (!do_login(*s, c, &r)) {
            add("login.ok", Status::Fail, r.describe());
            return nullptr;
        }
        const json& res = r.resp.result;
        std::string why;
        std::vector<std::string> names;
        if (res.contains("granted_scopes") && res["granted_scopes"].is_array())
            for (const auto& n : res["granted_scopes"]) names.push_back(n.is_string() ? n.get<std::string>() : "?");
        if (!res.contains("session_expires_in_ms") || !res["session_expires_in_ms"].is_number_integer() ||
            res["session_expires_in_ms"].get<long long>() <= 0)
            why = "session_expires_in_ms missing or not positive";
        else if (ScopeSetOr(names) != c.granted) why = "granted_scopes differ from the pairing result";
        else if (!res.contains("capabilities") || !res["capabilities"].is_array())
            why = "capabilities is not an array of Capability (PROTOCOL.md 4.3)";
        expect("login.ok", why.empty(), why);
        if (res.contains("capabilities")) login_manifest_ = res["capabilities"];
        if (why.empty()) session_ttl_ms_ = res["session_expires_in_ms"].get<long long>();

        r = call(*s, "system.getInfo");
        why.clear();
        if (!r.ok()) why = r.describe();
        else if (!r.resp.result.contains("provider") || !r.resp.result["provider"].is_object() ||
                 !r.resp.result["provider"].contains("id"))
            why = "logged-in result lacks provider{id,name,version}";
        else if (!r.resp.result["platform"].is_string() ||
                 !std::set<std::string>{"ps4", "ps5", "host"}.count(r.resp.result["platform"].get<std::string>()))
            why = "platform must be ps4|ps5|host";
        else if (!bridge_release_ok(r.resp.result)) why = kBadRelease;
        expect("system.info_full", why.empty(), why);

        // PROTOCOL.md 3.1 step 10: params are checked before CONFLICT ("already logged in").
        r = call(*s, "auth.login", json::object());
        expect_error("login.check_order", r, proto::ErrorCode::InvalidRequest, " (auth.login without params on a logged-in connection)");

        // PROTOCOL.md 4.3: a connection's requests are handled in order, so a request that arrives right after a
        // successful auth.login is checked as signed with that login's key. (Clients wait for the login response.)
        if (auto p = open()) {
            std::string pn = proto::generate_nonce();
            proto::Request l, q;
            l.id = "pl-login";
            l.method = "auth.login";
            l.params = {{"device_id", c.device_id}, {"client_nonce", pn},
                        {"proof", *proto::login_proof(c.device_secret, p->server_nonce, pn)}};
            q.id = "pl-next";
            q.method = "system.getStatus";
            p->conn.send_text(proto::encode(l));
            p->conn.send_text(proto::sign_request(q, 1, *proto::derive_session_key(c.device_secret, p->server_nonce, pn)));
            auto lr = wait_for(*p, std::string("pl-login"));
            auto qr = wait_for(*p, std::string("pl-next"));
            expect("login.pipelined_signed", lr.ok() && qr.ok(),
                   "auth.login -> " + lr.describe() + "; signed request sent behind it -> " + qr.describe());
        }
        return s;
    }

    // PROTOCOL.md 4.2: closing the connection that began a pairing cancels it. PROTOCOL.md 2: lengths count
    // Unicode code points. Runs after the main pairing, so the codes it causes are never needed.
    void pairing_slot() {
        if (fatal_) return;
        auto begin_on = [&](std::unique_ptr<Session>& s, const std::string& name) {
            // Right after a close the Bridge may not have noticed it yet: retry a CONFLICT for a moment.
            auto deadline = Clock::now() + ms(3000);
            for (;;) {
                auto r = pair_begin(s, {{"client_name", name}, {"client_kind", "tv"},
                                        {"requested_scopes", json::array()}, {"client_nonce", proto::generate_nonce()}});
                if (!r.is_error(proto::ErrorCode::Conflict) || Clock::now() >= deadline) return r;
                std::this_thread::sleep_for(ms(100));
            }
        };
        std::string a64;
        for (int i = 0; i < 64; ++i) a64 += "\xc3\xa3";  // U+00E3: 64 code points, 128 UTF-8 bytes
        auto a = open();
        if (!a) return;
        auto over = begin_on(a, a64 + "\xc3\xa3");
        auto at = begin_on(a, a64);
        expect("pairing.client_name_code_points", over.is_error(proto::ErrorCode::InvalidRequest) && at.ok(),
               "client_name of 65 code points -> " + over.describe() + "; of 64 code points (128 bytes) -> " + at.describe());
        if (!at.ok() && !begin_on(a, "nova-conformance").ok())
            return add("pairing.close_cancels", Status::Skip, "could not start a pairing to cancel");
        a.reset();
        auto b = open();
        if (!b) return;
        auto r = begin_on(b, "nova-conformance");
        expect("pairing.close_cancels", r.ok(), "the closed connection's pairing still blocks auth.pair.begin: " + r.describe());
    }

    static proto::ScopeSet ScopeSetOr(const std::vector<std::string>& names) {
        return proto::ScopeSet::from_strings(names).value_or(proto::ScopeSet(~0u));
    }

    void integrity(const Credentials& c) {
        std::string why;
        // Valid MAC, then a gap in seq (strictly increasing allows gaps).
        if (auto s = logged_in(c, &why)) {
            auto r = call(*s, "system.getStatus");
            expect("mac.valid_request", r.ok(), "signed request rejected: " + r.describe());
            proto::Request req;
            req.method = "system.getStatus";
            req.id = "gap";
            s->seq += 5;
            r = send_wait(*s, build(*s, req), "gap");
            expect("seq.gap_accepted", r.ok(), "seq is 'strictly increasing', gaps must be accepted; got " + r.describe());
            // Only the top-level "mac" (the last member) is signed; a nested "mac" in params is ordinary data.
            r = call(*s, "system.getStatus", {{"conformance", {{"mac", std::string(64, 'a')}}}});
            expect("mac.nested_in_params", r.ok(), "signed request with a nested \"mac\" in params rejected: " + r.describe());
        } else {
            add("mac.valid_request", Status::Fail, why);
        }

        auto expect_replay = [&](const std::string& id, auto make_bad) {
            std::string w;
            auto s = logged_in(c, &w);
            if (!s) return add(id, Status::Fail, w);
            auto first = call(*s, "system.getStatus");
            if (!first.ok()) return add(id, Status::Fail, "setup request failed: " + first.describe());
            std::string bad = make_bad(*s);
            auto r = send_wait(*s, bad, json::parse(bad)["id"].get<std::string>());
            bool replay = r.is_error(proto::ErrorCode::ReplayDetected);
            Reply after;
            if (replay) after = wait_for(*s, std::string("never"), ms(2000));
            const bool closed = after.kind == Reply::Closed;
            expect(id, replay && closed && after.close_code == ws::close_code::PolicyViolation,
                   !replay  ? "expected REPLAY_DETECTED, got " + r.describe()
                   : closed ? "closed with " + std::to_string(after.close_code) + ", expected 1008 (PROTOCOL.md 1)"
                            : "REPLAY_DETECTED but the connection stayed open (PROTOCOL.md 4.3: it closes)");
        };
        expect_replay("mac.missing", [&](Session& s) {
            proto::Request req;
            req.id = "unsigned";
            req.method = "system.getStatus";
            return build(s, req, /*sign=*/false);
        });
        expect_replay("mac.tampered", [&](Session& s) {
            proto::Request req;
            req.id = "tampered";
            req.method = "system.getStatus";
            std::string t = build(s, req);
            auto pos = t.find("\"id\":\"tampered\"");
            t.replace(pos, 15, "\"id\":\"tampereD\"");
            return t;
        });
        // Correct HMAC, but "mac" placed before "params" instead of last: not the canonical form (PROTOCOL.md 4.3).
        expect_replay("mac.not_last", [&](Session& s) {
            proto::Request req;
            req.id = "mac-first";
            req.method = "system.getStatus";
            req.seq = ++s.seq;
            req.mac = std::string();
            std::string t = proto::to_json(req).dump();  // sorted keys: "mac" comes before "method"
            std::string mac = proto::to_hex(proto::hmac_sha256(*s.key, t));
            return t.insert(t.find(R"("mac":"")") + 7, mac);
        });
        std::string replayed;
        expect_replay("seq.replay", [&](Session& s) {
            proto::Request req;
            req.id = "replayed";
            req.method = "system.getStatus";
            replayed = build(s, req);
            s.conn.send_text(replayed);  // first copy is valid
            wait_for(s, std::string("replayed"));
            return replayed;  // exact replay
        });
        expect_replay("seq.non_increasing", [&](Session& s) {
            proto::Request req;
            req.id = "stale";
            req.method = "system.getStatus";
            return proto::sign_request(req, s.seq, *s.key);  // same seq as the last accepted request
        });
    }

    void capabilities_and_scopes(Session& s, const Credentials& c) {
        auto r = call(s, "system.getCapabilities");
        std::vector<proto::Capability> caps;
        int newer = 0;
        std::string why;
        if (!r.ok()) why = r.describe();
        else if (!r.resp.result.is_object() || !r.resp.result.contains("capabilities") || !r.resp.result["capabilities"].is_array())
            why = "result must be {capabilities:[...]}";
        else
            for (const auto& j : r.resp.result["capabilities"]) {
                if (proto::needs_unknown_scope(j)) {  // PROTOCOL.md 9: from a newer minor, skipped
                    ++newer;
                    continue;
                }
                auto cap = proto::capability_from_json(j);
                if (!cap) {
                    why = "malformed capability: " + j.dump().substr(0, 160);
                    break;
                }
                caps.push_back(*cap);
            }
        expect("capabilities.manifest", why.empty(), why, std::to_string(caps.size()) + " capabilities" +
                                                               (newer ? ", " + std::to_string(newer) + " skipped (scope unknown to this tool)" : ""));
        if (!why.empty()) return;
        caps_ = caps;

        std::vector<std::string> bad;
        for (const auto& cap : caps) {
            bool should = !cap.permission_required || c.granted.has(*cap.permission_required);
            if (cap.granted != should) bad.push_back(cap.id);
        }
        expect("capabilities.granted_matches_scopes", bad.empty(), "granted inconsistent with session scopes for: " + join(bad));
        bad.clear();
        for (const auto& cap : caps)
            if (!cap.supported && cap.available) bad.push_back(cap.id);
        expect("capabilities.unsupported_not_available", bad.empty(), "supported=false but available=true: " + join(bad));
        std::set<std::string> a, b;
        for (const auto& cap : caps) a.insert(cap.id);
        if (login_manifest_.is_array())
            for (const auto& j : login_manifest_)
                if (!proto::needs_unknown_scope(j)) b.insert(j.value("id", ""));
        expect("capabilities.login_manifest_matches", a == b, "login manifest ids differ from system.getCapabilities");

        // Methods whose capability is unsupported / unavailable must say so (never a fake success).
        auto probe = [&](const std::string& id, auto pred, proto::ErrorCode code) {
            std::vector<std::string> tried, wrong;
            for (const auto& m : proto::all_methods()) {
                if (m.capability.empty() || (m.scope && !c.granted.has(*m.scope))) continue;
                auto cap = find_cap(std::string(m.capability));
                if (!cap || !pred(*cap)) continue;
                auto rr = call(s, std::string(m.name), probe_params(m.name));
                tried.push_back(std::string(m.name));
                if (!rr.is_error(code)) wrong.push_back(std::string(m.name) + " -> " + rr.describe());
                if (tried.size() >= 4) break;
            }
            if (tried.empty()) return add(id, Status::Skip, "no capability in that state in the manifest");
            expect(id, wrong.empty(), join(wrong), "probed " + join(tried));
        };
        probe("capabilities.unsupported_rejected", [](const proto::Capability& k) { return !k.supported; },
              proto::ErrorCode::CapabilityUnsupported);
        probe("capabilities.unavailable_rejected", [](const proto::Capability& k) { return k.supported && !k.available; },
              proto::ErrorCode::CapabilityUnavailable);

        // Scope denial with a harmless target (nothing exists to modify if the server wrongly allows it).
        for (const char* m : {"auth.devices.list", "auth.devices.revoke", "jobs.cancel", "plugins.setEnabled", "profiles.apply"}) {
            const auto* mi = proto::find_method(m);
            if (!mi || !mi->scope || c.granted.has(*mi->scope)) continue;
            auto cap = find_cap(std::string(mi->capability));
            if (!cap || !cap->supported || !cap->available) continue;
            auto rr = call(s, m, probe_params(m));
            expect_error("scope.denied", rr, proto::ErrorCode::PermissionDenied,
                         std::string(" for ") + m + " without " + std::string(proto::to_string(*mi->scope)));
            return;
        }
        add("scope.denied", Status::Skip, "no supported+available capability needs a scope this device lacks");
    }

    std::optional<proto::Capability> find_cap(const std::string& id) const {
        for (const auto& c : caps_)
            if (c.id == id) return c;
        return std::nullopt;
    }
    bool usable(const std::string& id) const {
        auto c = find_cap(id);
        return c && c->usable();
    }

    // Waits for a job's terminal event; returns the last job state seen in events.
    std::optional<proto::Job> wait_job(Session& s, const std::string& job_id) {
        auto deadline = Clock::now() + o_.job_timeout;
        std::size_t seen = 0;
        while (Clock::now() < deadline) {
            for (; seen < s.events.size(); ++seen) {
                const auto& e = s.events[seen];
                if (e.correlation_id != job_id) continue;
                auto j = proto::job_from_json(e.payload);
                if (j && proto::is_terminal(j->state)) return j;
            }
            wait_for(s, std::string("never"), ms(100));
            if (s.conn.closed()) break;
        }
        return std::nullopt;
    }

    void jobs_and_events(Session& s, const Credentials& c) {
        if (!usable("events")) {
            add("events.subscribe", Status::Skip, "capability events not usable");
            add("events.subscribe_result", Status::Skip, "capability events not usable");
            add("events.subscription_limit", Status::Skip, "capability events not usable");
        } else {
            auto r = call(s, "events.subscribe", {{"events", {"job.*"}}});
            expect("events.subscribe", r.ok(), r.describe());
            // PROTOCOL.md 8: both calls return {subscribed: [every pattern in the connection's set after the call]}.
            auto r2 = call(s, "events.subscribe", {{"events", {"update.completed"}}});
            auto r3 = call(s, "events.unsubscribe", {{"events", {"update.completed"}}});
            auto set_of = [](const Reply& x) {
                std::optional<std::set<std::string>> out;
                if (!x.ok() || !x.resp.result.is_object() || !x.resp.result.contains("subscribed") ||
                    !x.resp.result["subscribed"].is_array())
                    return out;
                out.emplace();
                for (const auto& p : x.resp.result["subscribed"]) {
                    if (!p.is_string()) return decltype(out){};
                    out->insert(p.get<std::string>());
                }
                return out;
            };
            auto shown = [](const Reply& x) { return x.ok() ? x.resp.result.dump() : x.describe(); };
            auto a = set_of(r), b = set_of(r2), d = set_of(r3);
            expect("events.subscribe_result",
                   a && a->count("job.*") && b && b->count("job.*") && b->count("update.completed") && d &&
                       d->count("job.*") && !d->count("update.completed"),
                   "expected {\"subscribed\":[patterns now in the set]}; subscribe job.* -> " + shown(r) +
                       ", subscribe update.completed -> " + shown(r2) + ", unsubscribe update.completed -> " + shown(r3));
            r = call(s, "events.subscribe", {{"events", {"not a pattern"}}});
            expect_error("events.invalid_pattern", r, proto::ErrorCode::InvalidRequest);
            // PROTOCOL.md 8: at most 64 patterns per connection; a subscribe that would exceed it changes nothing.
            // The patterns match no event, so nothing extra is delivered.
            auto many = [](int from, int n) {
                json list = json::array();
                for (int i = from; i < from + n; ++i) list.push_back("conformance.p" + std::to_string(i));
                return list;
            };
            call(s, "events.subscribe", {{"events", many(0, 32)}});
            call(s, "events.subscribe", {{"events", many(32, 8)}});  // with job.*: 41 patterns
            auto over = call(s, "events.subscribe", {{"events", many(40, 30)}});
            call(s, "events.unsubscribe", {{"events", many(0, 32)}});
            auto after = set_of(call(s, "events.unsubscribe", {{"events", many(32, 8)}}));
            expect("events.subscription_limit",
                   over.is_error(proto::ErrorCode::InvalidRequest) && after && after->size() == 1 && after->count("job.*"),
                   "41 patterns + 30 new: expected INVALID_REQUEST and no pattern added, got " + over.describe() +
                       ", then " + (after ? std::to_string(after->size()) : std::string("no")) +
                       " patterns left after removing the 40 (expected only job.*)");
        }
        if (!usable("diagnostics") || !usable("jobs") || !usable("events")) {
            add("jobs.lifecycle", Status::Skip, "capabilities diagnostics/jobs/events not all usable");
            return;
        }
        auto r = call(s, "diagnostics.getReport", json::object(), std::string("conformance-") + proto::random_hex(4));
        auto job = r.ok() ? proto::job_from_json(r.resp.result) : std::nullopt;
        expect("jobs.start", job.has_value(), "diagnostics.getReport must return a Job: " + r.describe());
        if (!job) return;
        auto done = wait_job(s, job->job_id);
        std::string why;
        if (!done) why = "no terminal job.* event within the job timeout";
        else {
            std::vector<std::string> names;
            for (const auto& e : s.events)
                if (e.correlation_id == job->job_id) names.push_back(e.event);
            std::string expected_last = done->state == proto::JobState::Completed ? "job.completed"
                                        : done->state == proto::JobState::Failed  ? "job.failed"
                                                                                  : "job.cancelled";
            if (names.empty() || names.back() != expected_last) why = "event sequence: " + join(names);
        }
        expect("jobs.lifecycle", why.empty(), why);

        r = call(s, "jobs.get", {{"job_id", job->job_id}});
        auto got = r.ok() ? proto::job_from_json(r.resp.result) : std::nullopt;
        expect("jobs.get", got && done && got->state == done->state,
               "jobs.get must return the job in its final state: " + r.describe());
        r = call(s, "jobs.get", {{"job_id", "conformance-nonexistent"}});
        expect_error("jobs.unknown", r, proto::ErrorCode::NotFound);

        std::string key = "conformance-idem-" + proto::random_hex(4);
        auto r1 = call(s, "diagnostics.getReport", json::object(), key);
        auto r2 = call(s, "diagnostics.getReport", json::object(), key);
        auto j1 = r1.ok() ? proto::job_from_json(r1.resp.result) : std::nullopt;
        auto j2 = r2.ok() ? proto::job_from_json(r2.resp.result) : std::nullopt;
        expect("jobs.idempotency", j1 && j2 && j1->job_id == j2->job_id,
               "same idempotency_key must return the same job (PROTOCOL.md 7): " + r1.describe() + " / " + r2.describe());

        if (!c.granted.has(proto::Scope::ManageJobs)) {
            add("jobs.cancel", Status::Skip, "device lacks MANAGE_JOBS");
        } else {
            if (done) {
                r = call(s, "jobs.cancel", {{"job_id", job->job_id}});
                expect_error("jobs.cancel_finished", r, proto::ErrorCode::Conflict);
            }
            r = call(s, "diagnostics.getReport", json::object(), "conformance-cancel-" + proto::random_hex(4));
            auto j = r.ok() ? proto::job_from_json(r.resp.result) : std::nullopt;
            if (!j) {
                add("jobs.cancel", Status::Fail, "could not start a job: " + r.describe());
            } else {
                r = call(s, "jobs.cancel", {{"job_id", j->job_id}});
                if (r.is_error(proto::ErrorCode::Conflict)) {
                    add("jobs.cancel", Status::Skip, "job finished before it could be cancelled");
                } else {
                    auto cj = r.ok() ? proto::job_from_json(r.resp.result) : std::nullopt;
                    // PROTOCOL.md 7: a job that runs may be answered as running; it must then end as cancelled.
                    const bool accepted = cj && (cj->state == proto::JobState::Cancelled || cj->state == proto::JobState::Running);
                    const std::string answer = cj ? "answered " + std::string(proto::to_string(cj->state)) : r.describe();
                    auto fin = accepted ? wait_job(s, j->job_id) : std::nullopt;
                    expect("jobs.cancel", fin && fin->state == proto::JobState::Cancelled,
                           "expected state cancelled, or running and then a job.cancelled event within the job timeout: " +
                               answer + (fin ? ", ended as " + std::string(proto::to_string(fin->state)) : std::string(", not ended")),
                           answer);
                }
            }
        }

        r = call(s, "events.unsubscribe", {{"events", {"job.*"}}});
        if (!r.ok()) return add("events.unsubscribe", Status::Fail, r.describe());
        std::size_t before = s.events.size();
        auto r3 = call(s, "diagnostics.getReport", json::object(), "conformance-unsub-" + proto::random_hex(4));
        wait_for(s, std::string("never"), ms(1500));
        std::size_t job_events = 0;
        for (std::size_t i = before; i < s.events.size(); ++i) job_events += s.events[i].event.rfind("job.", 0) == 0;
        expect("events.unsubscribe", r3.ok() && job_events == 0,
               std::to_string(job_events) + " job.* events after unsubscribe (" + r3.describe() + ")");
    }

    void limits_traffic() {
        if (fatal_) return;
        const std::string hdr = R"({"protocol":"nova.bridge","version":"1.0","method":"system.getInfo",)";
        // Frame size: just under the limit is accepted, just over is refused.
        if (auto s = open()) {
            std::size_t overhead = hdr.size() + 64;
            std::string under(proto::kMaxMessageBytes - overhead, 'x');
            auto r = send_wait(*s, hdr + R"("id":"under","params":{"pad":")" + under + "\"}}", "under");
            auto s2 = open();
            Reply r2;
            if (s2) r2 = send_wait(*s2, hdr + R"("id":"over","params":{"pad":")" + std::string(proto::kMaxMessageBytes + 1, 'x') + "\"}}", "over");
            bool over_ok = (r2.kind == Reply::Closed && r2.close_code == ws::close_code::MessageTooBig) ||
                           r2.is_error(proto::ErrorCode::PayloadTooLarge);
            expect("limits.frame_size", r.ok() && over_ok,
                   "just under 256 KiB -> " + r.describe() + "; just over -> " + r2.describe());
        }
        // Pipelining within the rate-limit burst: every request is answered.
        if (auto s = open()) {
            std::set<std::string> want;
            for (int i = 0; i < 30; ++i) {
                std::string id = "p" + std::to_string(i);
                want.insert(id);
                s->conn.send_text(hdr + R"("id":")" + id + R"(","params":{}})");
            }
            auto deadline = Clock::now() + o_.timeout;
            while (!want.empty() && Clock::now() < deadline) {
                std::string text;
                if (s->conn.recv(text, ms(200)) != Conn::Kind::Text) continue;
                observe(*s, text);
                auto j = json::parse(text, nullptr, false);
                if (j.is_object() && j.contains("id") && j["id"].is_string()) want.erase(j["id"].get<std::string>());
            }
            expect("limits.pipelining", want.empty(), std::to_string(want.size()) + " of 30 pipelined requests unanswered");
        }
        add("limits.in_flight", Status::Skip,
            "not observable black-box: no protocol method is slow on demand and the rate-limit burst (40) is below "
            "the in-flight limit (64)");
        // Request rate: 20/s, burst 40.
        if (auto s = open()) {
            for (int i = 0; i < 60; ++i)
                s->conn.send_text(hdr + R"("id":"r)" + std::to_string(i) + R"(","params":{}})");
            int limited = 0, answered = 0;
            long long retry_after = -1;
            auto deadline = Clock::now() + o_.timeout;
            while (answered < 60 && Clock::now() < deadline) {
                std::string text;
                if (s->conn.recv(text, ms(200)) != Conn::Kind::Text) continue;
                observe(*s, text);
                auto j = json::parse(text, nullptr, false);
                if (!j.is_object() || !j.contains("id")) continue;
                ++answered;
                if (j.value("status", "") == "error" && j["error"].value("code", "") == "RATE_LIMITED") {
                    ++limited;
                    const json& d = j["error"].value("details", json::object());
                    if (d.contains("retry_after_ms") && d["retry_after_ms"].is_number_integer())
                        retry_after = d["retry_after_ms"].get<long long>();
                }
            }
            std::this_thread::sleep_for(ms(std::clamp<long long>(retry_after, 0, 5000) + 1100));
            auto again = call(*s, "system.getInfo");
            expect("limits.rate", limited > 0 && retry_after >= 0 && again.ok(),
                   "60 requests at once: " + std::to_string(limited) + " RATE_LIMITED, retry_after_ms=" +
                       std::to_string(retry_after) + ", after waiting: " + again.describe(),
                   std::to_string(limited) + " of 60 rate limited");
        }
    }

    // PROTOCOL.md 1: a connection that never logs in is closed after 30 s with 1008 "idle", with no error before
    // the close. Runs on its own thread: it touches only its own Conn. Returns why it failed, or "".
    std::string idle_timeout() {
        Conn c;
        std::string err, text;
        const auto start = Clock::now();
        if (!c.open(o_, o_.timeout, err)) return "could not connect: " + err;
        idle_open_ = true;  // limits_connections counts it
        if (c.recv(text, o_.timeout) != Conn::Kind::Text) return idle_open_ = false, "no hello";
        auto k = c.recv(text, ms(45000));
        idle_open_ = false;
        const double secs = std::chrono::duration<double>(Clock::now() - start).count();
        if (k == Conn::Kind::Text) return "got a message before the close: " + text.substr(0, 120);
        if (k == Conn::Kind::Timeout) return "still open after 45 s";
        if (c.close_code() != ws::close_code::PolicyViolation || c.close_reason() != "idle")
            return "closed with " + std::to_string(c.close_code()) + " \"" + c.close_reason() + "\", expected 1008 \"idle\"";
        if (secs < 29 || secs > 36) return "closed after " + std::to_string(secs) + " s, expected about 30 s";
        return "";
    }

    // PROTOCOL.md 1: at least 8 connections; beyond its limit a Bridge answers HTTP 503 with Retry-After.
    // A busy Bridge may still count connections that have just closed: with fewer than 8, it is asked twice more.
    void limits_connections(int session_open, int attempt = 1) {
        if (fatal_) return;
        std::vector<std::unique_ptr<Conn>> held;
        int status = 0;
        bool retry_after = false;
        std::string err;
        const int already_open = session_open + (idle_open_ ? 1 : 0);
        while (held.size() < 64) {
            auto c = std::make_unique<Conn>();
            if (!c->open(o_, o_.timeout, err)) {
                status = c->http_status();
                retry_after = c->http_header("retry-after");
                break;
            }
            held.push_back(std::move(c));
        }
        const int accepted = int(held.size()) + already_open;
        const bool refused = held.size() < 64;
        held.clear();
        // Let the Bridge notice the closes before the next checks connect.
        for (auto deadline = Clock::now() + ms(3000); Clock::now() < deadline && !open();) std::this_thread::sleep_for(ms(100));
        if (accepted < 8 && attempt < 3) {
            std::this_thread::sleep_for(ms(1000));
            return limits_connections(session_open, attempt + 1);
        }
        const std::string at_try = attempt > 1 ? " (at try " + std::to_string(attempt) + ")" : "";
        if (!refused)
            return add("limits.connections", Status::Skip, "64 connections accepted; the limit was not reached" + at_try);
        expect("limits.connections", accepted >= 8 && status == 503 && retry_after,
               std::to_string(accepted) + " connections accepted, then " +
                   (status ? "HTTP " + std::to_string(status) + (retry_after ? "" : " without Retry-After") : err) +
                   " (expected at least 8, then HTTP 503 with Retry-After)" + at_try,
               std::to_string(accepted) + " connections, then HTTP 503 with Retry-After" + at_try);
    }

    // PROTOCOL.md 4.3: at expiry the server sends an id-null SESSION_EXPIRED, publishes session.ended and closes
    // with 1008. Waits for the lifetime, so it runs only when that is short (mock: --session-ttl-ms).
    void session_expiry(const Credentials& c) {
        const std::string id = "session.expiry";
        if (fatal_) return;
        if (session_ttl_ms_ <= 0 || session_ttl_ms_ > 15000)
            return add(id, Status::Skip, "session lifetime " + std::to_string(session_ttl_ms_) +
                                             " ms; checked when it is at most 15 s (mock: --session-ttl-ms)");
        std::string why;
        auto s = logged_in(c, &why);
        auto watcher = s ? logged_in(c, &why) : nullptr;  // logs in later, so it outlives `s`
        if (!s || !watcher) return add(id, Status::Fail, why);
        auto sub = call(*watcher, "events.subscribe", {{"events", {"session.ended"}}});
        if (!sub.ok()) return add(id, Status::Fail, "events.subscribe: " + sub.describe());
        auto notice = wait_for(*s, std::nullopt, ms(session_ttl_ms_ + 5000));  // nothing sent: the server speaks first
        auto after = notice.is_error(proto::ErrorCode::SessionExpired) ? wait_for(*s, std::string("never"), ms(2000)) : Reply{};
        auto seen = [&] {
            for (const auto& e : watcher->events)
                if (e.event == "session.ended") return true;
            return false;
        };
        for (auto deadline = Clock::now() + ms(2000); !seen() && Clock::now() < deadline;)
            wait_for(*watcher, std::string("never"), ms(100));
        if (!notice.is_error(proto::ErrorCode::SessionExpired)) why = "expected an id-null SESSION_EXPIRED, got " + notice.describe();
        else if (after.kind != Reply::Closed) why = "the connection stayed open after SESSION_EXPIRED";
        else if (after.close_code != ws::close_code::PolicyViolation) why = "closed with " + std::to_string(after.close_code) + ", expected 1008";
        else if (!seen()) why = "no session.ended event for another subscribed session";
        expect(id, why.empty(), why, "after " + std::to_string(session_ttl_ms_) + " ms: SESSION_EXPIRED, session.ended, close 1008");
    }

    void limits_auth(const std::optional<Credentials>& creds) {
        if (fatal_) return;
        // Failed auth attempts: 5 per minute per address (auth.login and auth.pair.complete), then RATE_LIMITED
        // with retry_after_ms. Run last: they block pairing and logins for a minute. Earlier checks made at most 3
        // failed logins, so the limit is reached within 6 wrong pairing proofs only if those count.
        auto limit_detail = [](const Reply& r, int attempts, const char* what) {
            if (!r.is_error(proto::ErrorCode::RateLimited))
                return "no RATE_LIMITED after " + std::to_string(attempts) + " " + what + " (last: " + r.describe() + ")";
            if (!r.rate_limited_with_retry_after()) return std::string("RATE_LIMITED without integer details.retry_after_ms");
            return "RATE_LIMITED on attempt " + std::to_string(attempts);
        };
        bool pairing_limited = false;
        if (auto s = open()) {
            int attempt = 0;
            std::string pairing_id;
            Reply r;
            for (int on_pairing = 0; attempt < 6 && !r.is_error(proto::ErrorCode::RateLimited); ++attempt, ++on_pairing) {
                if (pairing_id.empty() || on_pairing == 3) {  // 3 failed completions cancel a pairing
                    r = pair_begin(s, {{"client_name", "nova-conformance"}, {"client_kind", "desktop"},
                                       {"requested_scopes", json::array()}, {"client_nonce", proto::generate_nonce()}});
                    pairing_id = r.ok() && r.resp.result.is_object() ? r.resp.result.value("pairing_id", "") : "";
                    if (pairing_id.empty()) break;
                    on_pairing = 0;
                }
                r = call(*s, "auth.pair.complete", {{"pairing_id", pairing_id}, {"proof", std::string(64, 'e')}});
            }
            pairing_limited = r.rate_limited_with_retry_after();
            if (pairing_limited && attempt == 1)  // only possible if attempts that must not count were counted
                add("limits.failed_pairing_counts", Status::Skip,
                    "the limit was already reached before the first wrong proof; cannot tell whether those count");
            else expect("limits.failed_pairing_counts", pairing_limited, limit_detail(r, attempt, "wrong pairing proofs"),
                        limit_detail(r, attempt, ""));
        }
        if (!creds) return add("limits.failed_logins", Status::Skip, "no device credentials");
        int attempt = 0;
        Reply r;
        for (; attempt < 7 && !r.is_error(proto::ErrorCode::RateLimited); ++attempt) {
            auto s = open();
            if (!s) break;
            r = call(*s, "auth.login", {{"device_id", creds->device_id}, {"client_nonce", proto::generate_nonce()},
                                        {"proof", std::string(64, 'e')}});
        }
        // Once wrong pairing proofs have reached the limit, the very first login must be refused too (one shared limit).
        bool shared_ok = !pairing_limited || attempt == 1;
        expect("limits.failed_logins", r.rate_limited_with_retry_after() && shared_ok,
               shared_ok ? limit_detail(r, attempt, "further failed logins")
                         : "logins are not limited by failed pairing proofs: " + limit_detail(r, attempt, ""),
               limit_detail(r, attempt, "") + (pairing_limited ? " (limit shared with pairing proofs)" : ""));
    }

    // Removes the device this run paired, using the session that is still logged in. Runs after every check
    // that needs the device and before the failed-auth checks, which block new logins for a minute.
    void revoke_self(Session* s, const Credentials& c) {
        const std::string id = "auth.revoke_self";
        if (!o_.revoke_self)
            return add(id, Status::Skip, "device " + c.device_id + " is left paired; use --revoke-self or revoke it on the console");
        std::unique_ptr<Session> fresh;
        std::string why;
        if (!s || s->conn.closed() || !call(*s, "system.getStatus").ok()) {  // e.g. its session expired
            fresh = logged_in(c, &why);
            if (!fresh) return add(id, Status::Fail, "cannot log in to revoke " + c.device_id + ": " + why);
            s = fresh.get();
        }
        auto cap = find_cap("auth.devices");
        if (!cap || !cap->supported || !cap->available)
            return add(id, Status::Fail, "PROTOCOL.md 4.2: auth.devices is supported and available on every v1 Bridge; revoke " +
                                             c.device_id + " on the console");
        auto other = logged_in(c, &why);  // a second connection of the same device
        // PROTOCOL.md 4.2: another device needs ADMIN_OPERATIONS, the session's own device does not.
        if (!c.granted.has(proto::Scope::AdminOperations)) {
            auto denied = call(*s, "auth.devices.revoke", {{"device_id", "conformance-nonexistent"}});
            expect_error("auth.revoke_other_denied", denied, proto::ErrorCode::PermissionDenied);
        }
        auto r = call(*s, "auth.devices.revoke", {{"device_id", c.device_id}});
        if (r.is_error(proto::ErrorCode::PermissionDenied))
            return add(id, Status::Fail, "revoking its own device needs no ADMIN_OPERATIONS (PROTOCOL.md 4.2); got " +
                                             r.describe() + "; revoke " + c.device_id + " on the console");
        // PROTOCOL.md 4.2: the response {revoked: device_id} comes first, then the connection closes.
        if (r.kind == Reply::Closed)
            return add(id, Status::Fail, r.describe() + " before the response (PROTOCOL.md 4.2: response first)");
        if (!r.ok()) return add(id, Status::Fail, r.describe());
        const json& res = r.resp.result;
        if (!res.is_object() || !res.contains("revoked") || res["revoked"] != c.device_id)
            return add(id, Status::Fail, "expected {\"revoked\":\"" + c.device_id + "\"}, got " + res.dump());
        if (wait_for(*s, std::string("never"), ms(2000)).kind != Reply::Closed)
            return add(id, Status::Fail, "this device's connection stayed open (PROTOCOL.md 4.2: revocation closes them)");
        // PROTOCOL.md 4.2: each of the device's connections gets an id-null UNAUTHENTICATED, then a 1008 close.
        if (!other) {
            add("auth.revoke_notice", Status::Fail, "second login failed: " + why);
        } else {
            auto n = wait_for(*other, std::nullopt, ms(2000));
            auto closed = n.kind == Reply::Response ? wait_for(*other, std::string("never"), ms(2000)) : n;
            expect("auth.revoke_notice",
                   n.is_error(proto::ErrorCode::Unauthenticated) && closed.kind == Reply::Closed &&
                       closed.close_code == ws::close_code::PolicyViolation,
                   "another connection of the device got " + n.describe() + ", then " + closed.describe() +
                       " (expected an id-null UNAUTHENTICATED, then close 1008)");
        }
        Reply l;
        auto t = open();
        if (t && do_login(*t, c, &l)) return add(id, Status::Fail, "the device can still log in after revocation");
        if (l.is_error(proto::ErrorCode::RateLimited))
            return add(id, Status::Pass, "revoked " + c.device_id + "; re-login not checked (rate limited)");
        expect(id, l.is_error(proto::ErrorCode::Unauthenticated), "login after revocation: " + l.describe(),
               "revoked " + c.device_id + "; its login is refused");
    }

    // ------------------------------------------------------------ draft 1.2: files, klog (PROTOCOL.md 10)
    // Not released, needs hardware test. The main device holds neither READ_FILES nor READ_KERNEL_LOG; a
    // second device asks for both (READ_FILES is opt-in, READ_KERNEL_LOG needs the user's approval).

    std::optional<Credentials> pair_draft_device() {
        auto s = open();
        if (!s) return std::nullopt;
        auto requested = proto::default_scopes(proto::ClientKind::Desktop);
        requested.add(proto::Scope::ReadFiles);
        requested.add(proto::Scope::ReadKernelLog);
        requested.add(proto::Scope::NotifyConsole);
        requested.add(proto::Scope::ReadDiscovery);
        requested.add(proto::Scope::PairRemotePlay);
        const std::string cn = proto::generate_nonce();
        auto r = pair_begin(s, {{"client_name", "nova-conformance-draft"}, {"client_kind", "desktop"},
                                {"requested_scopes", requested.to_strings()}, {"client_nonce", cn}});
        const std::string pid = r.ok() && r.resp.result.is_object() ? r.resp.result.value("pairing_id", "") : "";
        approval_checks(r);
        auto code = pid.empty() || !o_.get_pairing_code ? std::nullopt : o_.get_pairing_code();
        if (!code) return draft_why_ = "second pairing: " + (pid.empty() ? r.describe() : "no pairing code"), std::nullopt;
        r = call(*s, "auth.pair.complete", {{"pairing_id", pid}, {"proof", proto::pairing_proof(*code, pid, cn)}});
        std::vector<std::string> names;
        if (r.ok() && r.resp.result.contains("granted_scopes") && r.resp.result["granted_scopes"].is_array())
            for (const auto& n : r.resp.result["granted_scopes"]) names.push_back(n.is_string() ? n.get<std::string>() : "?");
        auto granted = proto::ScopeSet::from_strings(names);
        if (!r.ok() || !granted || !requested.contains(*granted))
            return draft_why_ = "second pairing: " + r.describe(), std::nullopt;
        return Credentials{r.resp.result.value("device_id", ""), r.resp.result.value("device_secret", ""), *granted};
    }

    // PROTOCOL.md 3.1: support before scope. The main session lacks the scope, so every method answers
    // CAPABILITY_UNSUPPORTED when the provider does not implement it, else PERMISSION_DENIED, whatever the params.
    bool check_order(Session& s, const std::string& id, const char* cap_id, std::initializer_list<std::pair<const char*, json>> calls) {
        auto cap = find_cap(cap_id);
        const bool supported = cap && cap->supported;
        const auto want = supported ? proto::ErrorCode::PermissionDenied : proto::ErrorCode::CapabilityUnsupported;
        std::vector<std::string> wrong;
        for (const auto& [m, p] : calls) {
            auto r = call(s, m, p);
            if (!r.is_error(want)) wrong.push_back(std::string(m) + " -> " + r.describe());
        }
        expect(id, wrong.empty(), "expected " + std::string(proto::to_string(want)) + ": " + join(wrong),
               supported ? "PERMISSION_DENIED without the scope, before params" : "CAPABILITY_UNSUPPORTED before the scope");
        return supported;
    }

    // Logs the draft device in when it holds `scope`; otherwise records why the group is skipped.
    std::unique_ptr<Session> draft_session(const std::optional<Credentials>& d, proto::Scope scope, const std::string& id,
                                           const std::string& not_granted) {
        std::string why = !d ? draft_why_ : !d->granted.has(scope) ? not_granted : "";
        std::unique_ptr<Session> s = why.empty() ? logged_in(*d, &why) : nullptr;
        if (!s) add(id, d && !d->granted.has(scope) && proto::opt_in_scopes().has(scope) ? Status::Fail : Status::Skip, why);
        return s;
    }

    static std::vector<std::string> names_of(const Reply& r) {
        std::vector<std::string> out;
        if (r.ok() && r.resp.result.contains("items") && r.resp.result["items"].is_array())
            for (const auto& e : r.resp.result["items"]) out.push_back(e.value("name", ""));
        return out;
    }

    void files_checks(Session& main, const std::optional<Credentials>& d) {
        const bool supported = check_order(main, "files.check_order", "files.read",
                                           {{"files.roots", json::object()},
                                            {"files.list", {{"root", "conformance-nonexistent"}, {"path", "../x"}}},
                                            {"files.stat", {{"limit", 0}}}});
        if (!supported) return add("files.granted", Status::Skip, "capability files.read not supported");
        // READ_FILES needs no approval: a provider that implements files.read grants it when it is named.
        auto s = draft_session(d, proto::Scope::ReadFiles, "files.granted", "READ_FILES was requested by name but not granted");
        if (!s) return;
        add("files.granted", Status::Pass, "READ_FILES granted when requested by name");
        if (!find_cap("files.read")->available) {
            auto r = call(*s, "files.roots");
            return expect_error("files.unavailable_rejected", r, proto::ErrorCode::CapabilityUnavailable);
        }
        auto r = call(*s, "files.roots");
        std::string why, avail, unavail;
        if (!r.ok() || !r.resp.result.contains("roots") || !r.resp.result["roots"].is_array()) why = r.describe();
        else
            for (const auto& root : r.resp.result["roots"]) {
                if (!root.is_object() || !root.contains("id") || !root["id"].is_string() || !root.contains("available") ||
                    !root["available"].is_boolean() || root.value("writable", true) != false)
                    why = "malformed root (needs id, available, writable:false in 1.2): " + root.dump();
                else if (root.contains("free_bytes") && (!root["free_bytes"].is_number_unsigned() || !root["available"].get<bool>()))
                    why = "free_bytes must be a non-negative integer, and only for an available root: " + root.dump();
                else (root["available"].get<bool>() ? avail : unavail) = root["id"].get<std::string>();
            }
        expect("files.roots", why.empty(), why, "available root: " + (avail.empty() ? "none" : avail));
        if (unavail.empty()) add("files.unavailable_root", Status::Skip, "no root is unavailable now");
        else expect_error("files.unavailable_root", call(*s, "files.list", {{"root", unavail}}), proto::ErrorCode::CapabilityUnavailable);
        expect_error("files.unknown_root", call(*s, "files.list", {{"root", "conformance-nonexistent"}}), proto::ErrorCode::NotFound);
        if (avail.empty()) {
            for (const char* id : {"files.params", "files.path_escapes", "files.list", "files.paging", "files.stat", "files.symlink_not_followed"})
                add(id, Status::Skip, "no available root");
            return;
        }
        // Parameters: checked before the root is looked up (PROTOCOL.md 3.1 step 10).
        std::vector<std::string> wrong;
        for (const json& p : {json::object(), json{{"root", ""}}, json{{"root", avail}, {"limit", 0}},
                              json{{"root", avail}, {"limit", 201}}, json{{"root", avail}, {"path", 7}},
                              json{{"root", "conformance-nonexistent"}, {"limit", 0}}}) {
            auto rr = call(*s, "files.list", p);
            if (!rr.is_error(proto::ErrorCode::InvalidRequest)) wrong.push_back(p.dump() + " -> " + rr.describe());
        }
        expect("files.params", wrong.empty(), "expected INVALID_REQUEST: " + join(wrong));
        wrong.clear();
        for (const char* p : {"..", "../x", "a/../../x", "/", "/etc", "./x", "a//b", "x/", "a\\b"})
            for (const char* m : {"files.list", "files.stat"}) {
                auto rr = call(*s, m, {{"root", avail}, {"path", p}});
                if (!rr.is_error(proto::ErrorCode::InvalidRequest)) wrong.push_back(std::string(m) + " " + p + " -> " + rr.describe());
            }
        expect("files.path_escapes", wrong.empty(), "expected INVALID_REQUEST: " + join(wrong));

        // Listing: entries {name, type}; then a directory with at least two entries for paging.
        auto list = [&](const std::string& path, std::optional<std::string> cursor, int limit) {
            json p = {{"root", avail}, {"path", path}, {"limit", limit}};
            if (cursor) p["cursor"] = *cursor;
            return call(*s, "files.list", p);
        };
        r = list("", std::nullopt, 200);
        why = r.ok() && r.resp.result.contains("items") && r.resp.result["items"].is_array() ? "" : r.describe();
        std::string symlink, some_entry, some_type;
        std::vector<std::string> subdirs;
        std::optional<std::string> paging_dir;
        if (why.empty()) {
            if (r.resp.result["items"].size() >= 2) paging_dir = "";
            for (const auto& e : r.resp.result["items"]) {
                const std::string n = e.value("name", ""), t = e.value("type", "");
                if (n.empty() || n.find('/') != std::string::npos || !std::set<std::string>{"dir", "file", "symlink", "other"}.count(t))
                    why = "malformed entry " + e.dump();
                if (t == "dir") subdirs.push_back(n);
                if (t == "symlink" && symlink.empty()) symlink = n;
                if (some_entry.empty()) some_entry = n, some_type = t;
            }
        }
        expect("files.list", why.empty(), why);
        for (std::size_t i = 0; !paging_dir && i < subdirs.size() && i < 8; ++i)
            if (names_of(list(subdirs[i], std::nullopt, 2)).size() >= 2) paging_dir = subdirs[i];
        if (!paging_dir) {
            add("files.paging", Status::Skip, "no directory with two entries near the root");
        } else {
            auto full = names_of(list(*paging_dir, std::nullopt, 200));
            std::vector<std::string> paged;
            std::optional<std::string> cursor;
            for (int i = 0; i < 400; ++i) {
                auto pr = list(*paging_dir, cursor, 1);
                if (!pr.ok() || pr.resp.result["items"].size() > 1) { paged.push_back("<" + pr.describe() + ">"); break; }
                for (const auto& n : names_of(pr)) paged.push_back(n);
                const json nc = pr.resp.result.value("next_cursor", json());
                if (!nc.is_string()) break;
                cursor = nc.get<std::string>();
            }
            expect("files.paging", paged == full, "limit 1 pages gave [" + join(paged) + "], one page gave [" + join(full) + "]",
                   std::to_string(full.size()) + " entries in " + std::to_string(paged.size()) + " pages");
        }
        if (some_entry.empty()) {
            add("files.stat", Status::Skip, "the root is empty");
        } else {
            auto st = call(*s, "files.stat", {{"root", avail}, {"path", some_entry}});
            auto missing = call(*s, "files.stat", {{"root", avail}, {"path", "conformance-nonexistent-" + proto::random_hex(4)}});
            expect("files.stat", st.ok() && st.resp.result.value("type", "") == some_type && missing.is_error(proto::ErrorCode::NotFound),
                   "stat " + some_entry + " -> " + (st.ok() ? st.resp.result.dump() : st.describe()) + "; a missing path -> " + missing.describe());
        }
        if (symlink.empty()) return add("files.symlink_not_followed", Status::Skip, "no symbolic link in the root");
        // Never followed: listing it or a path through it is NOT_FOUND; stat reports the link itself.
        auto through = list(symlink + "/x", std::nullopt, 1);
        auto as_dir = list(symlink, std::nullopt, 1);
        auto st = call(*s, "files.stat", {{"root", avail}, {"path", symlink}});
        expect("files.symlink_not_followed",
               through.is_error(proto::ErrorCode::NotFound) && as_dir.is_error(proto::ErrorCode::NotFound) && st.ok() &&
                   st.resp.result.value("type", "") == "symlink",
               "list " + symlink + " -> " + as_dir.describe() + "; list through it -> " + through.describe() + "; stat -> " +
                   (st.ok() ? st.resp.result.dump() : st.describe()));
    }

    void klog_checks(Session& main, const std::optional<Credentials>& d) {
        if (!check_order(main, "klog.check_order", "klog.read", {{"klog.read", {{"limit", 0}}}}))
            return add("klog.read", Status::Skip, "capability klog.read not supported");
        auto s = draft_session(d, proto::Scope::ReadKernelLog, "klog.read",
                               "READ_KERNEL_LOG not granted: it needs the user's approval, which a provider with no way to "
                               "ask never gives (mock: --approve-privileged; host: --approve-elevated)");
        if (!s) return;
        auto first = call(*s, "klog.read", {{"limit", 2}});
        // Never a fake success: with the source off the answer is CAPABILITY_UNAVAILABLE.
        if (first.is_error(proto::ErrorCode::CapabilityUnavailable))
            return add("klog.read", Status::Pass, "CAPABILITY_UNAVAILABLE (the klog service is off); paging not checked");
        auto valid_page = [](const Reply& r, std::size_t limit) {
            if (!r.ok() || !r.resp.result.contains("items") || !r.resp.result["items"].is_array() ||
                r.resp.result["items"].size() > limit || !r.resp.result.contains("next_cursor") || !r.resp.result["next_cursor"].is_string())
                return false;
            for (const auto& e : r.resp.result["items"])
                if (!e.contains("ts") || !e["ts"].is_string() || !e.contains("text") || !e["text"].is_string()) return false;
            return true;
        };
        expect("klog.read", valid_page(first, 2), "expected {items:[{ts,text}] (at most limit), next_cursor: string}, got " +
                                                      (first.ok() ? first.resp.result.dump().substr(0, 200) : first.describe()));
        // Redaction v1 (PROTOCOL.md 10.2, 10.5): a provider that says so sends lines the rule leaves as they are.
        auto page = call(*s, "klog.read", {{"limit", 200}});
        if (!page.ok() || page.resp.result.value("redaction", "") != "v1") {
            add("klog.redaction", Status::Skip, "the provider does not say it redacts lines (no redaction: \"v1\")");
        } else {
            std::vector<std::string> raw;
            for (const auto& e : page.resp.result.value("items", json::array())) {
                const std::string t = e.value("text", "");
                if (t != "<withheld>" && proto::redact_evidence(t) != t) raw.push_back(t.substr(0, 60));
            }
            expect("klog.redaction", raw.empty(), "lines not redacted (v1): " + join(raw),
                   std::to_string(page.resp.result["items"].size()) + " lines, all redacted (v1)");
        }
        std::vector<std::string> wrong;
        for (const json& p : {json{{"limit", 0}}, json{{"limit", 201}}, json{{"cursor", "conformance-bogus"}}, json{{"cursor", 5}}}) {
            auto rr = call(*s, "klog.read", p);
            if (!rr.is_error(proto::ErrorCode::InvalidRequest)) wrong.push_back(p.dump() + " -> " + rr.describe());
        }
        expect("klog.params", wrong.empty(), "expected INVALID_REQUEST: " + join(wrong));
        if (!valid_page(first, 2)) return add("klog.paging", Status::Skip, "first read failed");
        // Two pages of two continue each other: together they are the start of one page of four (no line lost
        // or repeated), unless the server reports `lost` lines in between.
        auto second = call(*s, "klog.read", {{"cursor", first.resp.result["next_cursor"]}, {"limit", 2}});
        auto both = call(*s, "klog.read", {{"limit", 4}});
        auto texts = [](const Reply& r) {
            std::vector<std::string> out;
            if (r.ok() && r.resp.result.contains("items"))
                for (const auto& e : r.resp.result["items"]) out.push_back(e.value("text", ""));
            return out;
        };
        auto a = texts(first), b = texts(second), all = texts(both);
        a.insert(a.end(), b.begin(), b.end());
        all.resize(std::min(all.size(), a.size()));
        const bool lost = second.ok() && second.resp.result.value("lost", 0) > 0;
        expect("klog.paging", valid_page(second, 2) && (a == all || lost),
               "pages [" + join(a) + "] differ from one read [" + join(all) + "]: " + second.describe(),
               std::to_string(a.size()) + " lines over two pages");
    }

    // ------------------------------------------------------------ draft 1.2: console notices (PROTOCOL.md 10.3)
    // A notice from the draft device (NOTIFY_CONSOLE is opt-in) shows one toast on a console; --limits sends a
    // few more until the per-device limit answers.

    void notify_checks(Session& main, const std::optional<Credentials>& d) {
        if (!check_order(main, "notify.check_order", "console.notify", {{"console.notify", {{"text", 7}}}}))
            return add("notify.granted", Status::Skip, "capability console.notify not supported");
        auto s = draft_session(d, proto::Scope::NotifyConsole, "notify.granted", "NOTIFY_CONSOLE was requested by name but not granted");
        if (!s) return;
        add("notify.granted", Status::Pass, "NOTIFY_CONSOLE granted when requested by name");
        std::vector<std::string> wrong;
        for (const json& p : {json::object(), json{{"text", ""}}, json{{"text", 7}}, json{{"text", std::string(proto::kMaxNoticeLength + 1, 'x')}},
                              json{{"text", "\x07\n\xe2\x80\xae  "}}}) {
            auto rr = call(*s, "console.notify", p);
            if (!rr.is_error(proto::ErrorCode::InvalidRequest)) wrong.push_back(p.dump() + " -> " + rr.describe());
        }
        expect("notify.params", wrong.empty(), "expected INVALID_REQUEST: " + join(wrong));
        // Text that looks private (PROTOCOL.md 10.3). A Bridge from before that rule shows it: no failure, and one notice used.
        auto priv = call(*s, "console.notify", {{"text", "nova-conformance 192.0.2.10"}});
        if (priv.ok()) add("notify.private", Status::Skip, "the Bridge does not refuse a text that looks private (from before that rule?)");
        else
            expect("notify.private", priv.is_error(proto::ErrorCode::InvalidRequest) && priv.describe().find("192.0.2.10") == std::string::npos,
                   "expected INVALID_REQUEST that does not repeat the text, got " + priv.describe());
        auto r = call(*s, "console.notify", {{"text", "nova-conformance test notice"}});
        // Other devices, or an earlier run, may have used up the console's minute: that is the limit at work, not a failure.
        if (r.rate_limited_with_retry_after())
            return add("notify.send", Status::Skip, "RATE_LIMITED: this console has shown its notices for this minute; run again after it");
        if (r.is_error(proto::ErrorCode::CapabilityUnavailable))
            return add("notify.send", Status::Pass, "CAPABILITY_UNAVAILABLE (no screen now); rate limit not checked");
        expect("notify.send", r.ok() && r.resp.result.is_object() && r.resp.result.empty(),
               "expected {}, got " + (r.ok() ? r.resp.result.dump() : r.describe()), "one notice shown on the console");
        if (!o_.limits) return;
        // At most 3 per device in 60 s (PROTOCOL.md 10.3; the console's own limit may come sooner): one was sent, the 4th is refused.
        Reply last;
        for (int i = 0; i < static_cast<int>(proto::kMaxNoticesPerDevice) && !last.is_error(proto::ErrorCode::RateLimited); ++i)
            last = call(*s, "console.notify", {{"text", "nova-conformance rate check"}});
        expect("notify.rate_limit", last.rate_limited_with_retry_after(), "expected RATE_LIMITED with retry_after_ms, got " + last.describe());
    }

    // ------------------------------------------------------------ draft 1.2: discovery probe (PROTOCOL.md 10.5)
    // Every key once, in order; values of the right type, strings already redacted (redaction v1 leaves them
    // as they are), title.id in its pattern. --limits probes again at once: RATE_LIMITED.

    void discovery_checks(Session& main, const std::optional<Credentials>& d) {
        if (!check_order(main, "discovery.check_order", "discovery.probe", {{"discovery.probe", json::object()}}))
            return add("discovery.granted", Status::Skip, "capability discovery.probe not supported");
        auto s = draft_session(d, proto::Scope::ReadDiscovery, "discovery.granted", "READ_DISCOVERY was requested by name but not granted");
        if (!s) return;
        add("discovery.granted", Status::Pass, "READ_DISCOVERY granted when requested by name");
        auto r = call(*s, "discovery.probe", json::object());
        const json& res = r.resp.result;
        std::vector<std::string> wrong;
        if (!r.ok() || !res.is_object() || res.value("redaction", "") != "v1" || !res.contains("items") || !res["items"].is_array() ||
            res["items"].size() != std::size(proto::kDiscoveryKeys))
            wrong.push_back("expected {redaction:\"v1\", items:[14 items]}, got " + (r.ok() ? res.dump() : r.describe()));
        int ok = 0;
        for (std::size_t i = 0; wrong.empty() && i < res["items"].size(); ++i) {
            const json& it = res["items"][i];
            const auto& k = proto::kDiscoveryKeys[i];
            const std::string key(k.key), type(k.type), status = it.is_object() ? it.value("status", "") : "";
            if (!it.is_object() || it.value("key", "") != key) {
                wrong.push_back("item " + std::to_string(i) + " should be " + key + ": " + it.dump());
                continue;
            }
            if (status != "ok" && status != "missing" && status != "unavailable" && status != "withheld") wrong.push_back(key + ": status " + it.dump());
            if (status != "ok") {
                if (it.contains("value")) wrong.push_back(key + ": value without status ok");
                continue;
            }
            ++ok;
            const json v = it.value("value", json());
            const bool typed = type == "string"    ? v.is_string()
                               : type == "integer" ? v.is_number_integer()
                               : type == "number"  ? v.is_number()
                                                   : v.is_boolean();
            if (!typed) wrong.push_back(key + ": not a " + type + ": " + v.dump());
            else if (key == "title.id" && !proto::is_valid_title_id(v.get<std::string>())) wrong.push_back("title.id outside its pattern");
            else if (type == "string" && key != "title.id") {
                const std::string sv = v.get<std::string>();
                if (proto::redact_evidence(sv) != sv) wrong.push_back(key + ": not redacted (v1)");
            }
        }
        expect("discovery.probe", wrong.empty(), join(wrong), std::to_string(ok) + " of 14 keys with a value, all redacted");
        if (!o_.limits) return;
        auto again = call(*s, "discovery.probe", json::object());
        expect("discovery.rate_limit", again.rate_limited_with_retry_after(), "expected RATE_LIMITED with retry_after_ms, got " + again.describe());
    }

    // ------------------------------------------------------------ draft 1.2: free space (PROTOCOL.md 10.6)
    // READ_TELEMETRY is a default scope, so the main device asks. Which disks are there is up to the console.

    void space_checks(Session& s) {
        const char* const kMethod = "storage.getSpace";
        auto cap = find_cap("storage.space");
        if (!cap || !cap->supported) {
            auto r = call(s, kMethod, {{"disk", "/"}});  // support comes before params; an older Bridge has no such method
            expect("space.unsupported",
                   r.is_error(proto::ErrorCode::CapabilityUnsupported) || (!cap && r.is_error(proto::ErrorCode::MethodNotFound)),
                   "expected CAPABILITY_UNSUPPORTED, got " + r.describe());
            return add("space.disks", Status::Skip, "capability storage.space not supported");
        }
        auto anonymous = open();
        if (anonymous) expect_error("space.needs_login", call(*anonymous, kMethod, {{"disk", "internal"}}), proto::ErrorCode::Unauthenticated);
        std::vector<std::string> wrong;
        for (const json& p : {json::object(), json{{"disk", nullptr}}, json{{"disk", 0}}, json{{"disk", json::array({"internal"})}},
                              json{{"disk", ""}}, json{{"disk", "/user"}}, json{{"disk", "/mnt/usb0"}}, json{{"disk", "../usb0"}},
                              json{{"disk", "usb8"}}, json{{"disk", "usb00"}}, json{{"disk", "USB0"}}, json{{"disk", "internal "}},
                              json{{"disk", std::string("internal\0", 9)}}, json{{"disk", "conformance-nonexistent"}}}) {
            auto rr = call(s, kMethod, p);
            if (!rr.is_error(proto::ErrorCode::InvalidRequest)) wrong.push_back(p.dump() + " -> " + rr.describe());
            else if (p.value("disk", json()) == "conformance-nonexistent" && rr.resp.error.message.find("nonexistent") != std::string::npos)
                wrong.push_back("the error repeats the name that was sent");
        }
        expect("space.params", wrong.empty(), "expected INVALID_REQUEST: " + join(wrong));
        wrong.clear();
        std::vector<std::string> there;
        int absent = 0, failed = 0;
        for (auto name : proto::kDiskNames) {
            const std::string disk(name);
            auto rr = call(s, kMethod, {{"disk", disk}});
            if (rr.is_error(proto::ErrorCode::CapabilityUnavailable)) {  // the read failed: never a made-up number
                ++failed;
                continue;
            }
            const json r = rr.ok() ? rr.resp.result : json();
            const json available = r.is_object() ? r.value("available", json()) : json();
            const bool numbers = r.is_object() && (r.contains("free_bytes") || r.contains("total_bytes"));
            if (!available.is_boolean() || r.value("disk", json()) != disk) {
                wrong.push_back(disk + " -> " + (rr.ok() ? r.dump() : rr.describe()));
            } else if (!available.get<bool>()) {
                ++absent;
                if (disk == "internal") wrong.push_back("internal is never absent: a read that fails is CAPABILITY_UNAVAILABLE");
                if (numbers) wrong.push_back(disk + " is not available but has a number: " + r.dump());
            } else {
                const json f = r.value("free_bytes", json()), t = r.value("total_bytes", json());
                there.push_back(disk);
                if (!f.is_number_unsigned() || !t.is_number_unsigned() || f.get<std::uint64_t>() > t.get<std::uint64_t>() ||
                    t.get<std::uint64_t>() > std::uint64_t(INT64_MAX))
                    wrong.push_back(disk + " needs integers 0 <= free_bytes <= total_bytes < 2^63: " + r.dump());
            }
        }
        expect("space.disks", wrong.empty(), join(wrong),
               "available: " + (there.empty() ? "none" : join(there)) + "; " + std::to_string(absent) + " absent, " +
                   std::to_string(failed) + " failed to read");
    }

    // ------------------------------------------------------------ draft 1.2: Remote Play registration (PROTOCOL.md 10.8)
    // On a console register.begin makes a real PIN and shows a notice; the PIN is given up at once. No PIN, account id
    // or user name goes into a result line.

    void remoteplay_checks(Session& main, const std::optional<Credentials>& d) {
        const bool users = check_order(main, "remoteplay.check_order_users", "remoteplay.users", {{"remoteplay.users", json::object()}});
        const bool reg = check_order(main, "remoteplay.check_order_register", "remoteplay.register",
                                     {{"remoteplay.register.begin", json::object()}, {"remoteplay.register.end", json::object()}});
        if (!users) add("remoteplay.users", Status::Skip, "capability remoteplay.users not supported");
        if (!reg) add("remoteplay.register", Status::Skip, "capability remoteplay.register not supported");
        if (!users && !reg) return;
        auto s = draft_session(d, proto::Scope::PairRemotePlay, users ? "remoteplay.users" : "remoteplay.register",
                               "PAIR_REMOTE_PLAY not granted: it needs the user's approval on the console (PROTOCOL.md 10.4)");
        if (!s) return;
        if (users) remoteplay_users_check(*s);
        if (reg) remoteplay_register_checks(*s);
    }

    // The console refused, or cannot now: an honest answer, but nothing more to check.
    static bool console_said_no(const Reply& r) {
        return r.is_error(proto::ErrorCode::CapabilityUnavailable) || r.is_error(proto::ErrorCode::BackendError);
    }

    void remoteplay_users_check(Session& s) {
        auto r = call(s, "remoteplay.users");
        if (console_said_no(r)) return add("remoteplay.users", Status::Skip, "the console did not give its users: " + r.describe());
        if (!r.ok() || !r.resp.result.is_object() || !r.resp.result.contains("users") || !r.resp.result["users"].is_array())
            return add("remoteplay.users", Status::Fail, r.ok() ? "expected {users: [...]}" : r.describe());
        std::vector<std::string> wrong;
        int with_account = 0, foreground = 0, i = 0;
        for (const auto& u : r.resp.result["users"]) {
            const std::string who = "user " + std::to_string(i++);
            if (!u.is_object() || !u.value("user_id", json()).is_number_integer() || !u.value("name", json()).is_string() ||
                !u.value("foreground", json()).is_boolean()) {
                wrong.push_back(who + ": needs user_id (integer), name (string), foreground (boolean)");
                continue;
            }
            foreground += u["foreground"].get<bool>();
            const std::string name = u["name"].get<std::string>();
            if (proto::display_safe(name) != name) wrong.push_back(who + ": the name is not display-safe");
            if (!u.contains("account_id") || u["account_id"].is_null()) continue;
            ++with_account;
            if (!u["account_id"].is_string() || !proto::is_valid_account_id(u["account_id"].get<std::string>()))
                wrong.push_back(who + ": account_id is not the base64 of 8 bytes, or is all zero (that is null)");
        }
        if (foreground > 1) wrong.push_back("more than one user in the foreground");
        expect("remoteplay.users", wrong.empty(), join(wrong),
               std::to_string(i) + " signed in, " + std::to_string(with_account) + " with an account");
    }

    void remoteplay_register_checks(Session& s) {
        const char *const kBegin = "remoteplay.register.begin", *const kEnd = "remoteplay.register.end";
        auto none = call(s, kEnd);
        if (none.is_error(proto::ErrorCode::CapabilityUnavailable))
            return add("remoteplay.register", Status::Skip, "not available now: " + none.describe());
        expect_error("remoteplay.end_without_pin", none, proto::ErrorCode::NotFound);
        auto r = call(s, kBegin);
        // Another device, or an earlier run, may hold the console's one PIN or have used up its minute.
        if (console_said_no(r) || r.is_error(proto::ErrorCode::Conflict) || r.rate_limited_with_retry_after())
            return add("remoteplay.register", Status::Skip, "no PIN from the console now: " + r.describe());
        auto valid = [](const Reply& b) {
            if (!b.ok() || !b.resp.result.is_object()) return false;
            const json pin = b.resp.result.value("pin", json()), left = b.resp.result.value("expires_in_s", json());
            return pin.is_string() && proto::is_valid_remoteplay_pin(pin.get<std::string>()) && left.is_number_integer() &&
                   left.get<std::int64_t>() >= 1 && left.get<std::int64_t>() <= proto::kMaxRegisterSeconds;
        };
        expect("remoteplay.register", valid(r), r.ok() ? "expected {pin: 8 digits, expires_in_s: 1..300}" : r.describe(),
               "a PIN, one notice shown on the console");
        auto again = call(s, kBegin);  // the same device replaces its own PIN
        if (again.ok()) expect("remoteplay.replace", valid(again), "expected {pin: 8 digits, expires_in_s: 1..300}");
        else add("remoteplay.replace", console_said_no(again) ? Status::Skip : Status::Fail, again.describe());
        auto end = call(s, kEnd);
        const json done = end.ok() && end.resp.result.is_object() ? end.resp.result.value("registered", json("absent")) : json("absent");
        if (again.ok() || !end.is_error(proto::ErrorCode::NotFound))
            expect("remoteplay.end", done.is_null() || done == false,
                   "expected {registered: false or null} (nothing was registered), got " + end.describe());
        expect_error("remoteplay.end_twice", call(s, kEnd), proto::ErrorCode::NotFound);
        if (!o_.limits) return;
        // At most 3 per device in 60 s: two were made, so the 4th is refused; the console's own limit may come sooner.
        Reply last;
        for (int i = 2; i <= static_cast<int>(proto::kMaxRegistersPerDevice) && !last.is_error(proto::ErrorCode::RateLimited); ++i)
            last = call(s, kBegin);
        expect("remoteplay.rate_limit", last.rate_limited_with_retry_after(), "expected RATE_LIMITED with retry_after_ms, got " + last.describe());
        call(s, kEnd);
    }

    // PROTOCOL.md 10.4: auth.pair.begin may say where the code is. With approval by code, entering one from the
    // screen approves the privileged scopes requested (the draft device asks for READ_KERNEL_LOG).
    void approval_checks(const Reply& begin) {
        const json shown = begin.ok() && begin.resp.result.is_object() ? begin.resp.result.value("code_shown_on", json()) : json();
        draft_code_shown_on_ = shown.is_string() ? shown.get<std::string>() : "output";
        if (shown.is_null()) return add("approval.code_shown_on", Status::Skip, "auth.pair.begin does not say (1.0: the output channel)");
        expect("approval.code_shown_on", shown == "output" || shown == "screen", "expected \"output\" or \"screen\", got " + shown.dump(),
               "code shown on " + draft_code_shown_on_ + " for a request with a privileged scope");
    }

    void approval_grant_check(const std::optional<Credentials>& d) {
        if (draft_code_shown_on_ != "screen" || !d)
            return add("approval.screen_grants", Status::Skip, "no pairing with the code on the screen");
        if (!d->granted.has(proto::Scope::ReadKernelLog))  // the answer does not tell this from a missing approval
            return add("approval.screen_grants", Status::Skip,
                       "READ_KERNEL_LOG not granted: right if the code was on the screen only because the output is closed (PROTOCOL.md 10.7)");
        add("approval.screen_grants", Status::Pass, "READ_KERNEL_LOG granted by the on-screen code");
    }

    // --revoke-self also removes the draft device (its own session may revoke it, PROTOCOL.md 4.2).
    void revoke_draft(const std::optional<Credentials>& d) {
        if (!o_.revoke_self || !d) return;
        auto s = logged_in(*d);
        auto r = s ? call(*s, "auth.devices.revoke", {{"device_id", d->device_id}}) : Reply{};
        if (!r.ok()) add("files.revoke_draft_device", Status::Fail, "could not revoke " + d->device_id + ": " + r.describe());
    }

    // ------------------------------------------------------------ ConsoleProvider (docs/PROVIDER.md)

    // NovaProvider, the SDK's reference ConsoleProvider, over this Bridge: the tri-state must follow the manifest
    // as PROVIDER.md specifies, call-time errors must be the typed ones, and nothing may throw.
    void provider_checks(const std::optional<Credentials>& creds) {
        if (fatal_) return;
        namespace pv = nova::provider;
        auto options = [&](bool with_creds) {
            pv::NovaProviderOptions po;
            po.endpoint = {o_.host, o_.port, o_.path};
            po.client_name = "nova-conformance-provider";
            po.timeout = o_.timeout;
            if (with_creds && creds) po.credentials = DeviceCredentials{creds->device_id, creds->device_secret};
            return po;
        };
        auto kind_of = [](const auto& r) { return r.ok() ? std::string("ok") : std::string(pv::to_string(r.error().kind)); };
        try {
            pv::NovaProvider anonymous(options(false));
            auto d = anonymous.detect();
            expect("provider.detect", d.ok() && d.value(), "detect() on a NOVA Bridge: " + (d.ok() ? "false" : pv::error_text(d.error())));
            auto t = open();
            std::string bridge_version = t ? t->hello.value("payload", json::object()).value("bridge_version", "") : "";
            auto v = anonymous.version();
            expect("provider.version", v.ok() && v.value() == bridge_version,
                   "version() " + (v.ok() ? "\"" + v.value() + "\"" : pv::error_text(v.error())) +
                       ", hello bridge_version \"" + bridge_version + "\"");
            auto ac = anonymous.capabilities();
            auto as = anonymous.status();
            expect("provider.no_credentials",
                   !ac.ok() && ac.error().kind == pv::ErrorKind::AuthRequired && !as.ok() &&
                       as.error().kind == pv::ErrorKind::AuthRequired,
                   "without pairing, capabilities() -> " + kind_of(ac) + ", status() -> " + kind_of(as) +
                       " (PROVIDER.md: authRequired)");
            std::vector<std::string> wrong;
            auto unsupported = [&](const char* op, const auto& r) {
                if (r.ok() || r.error().kind != pv::ErrorKind::NotSupported) wrong.push_back(std::string(op) + " -> " + kind_of(r));
            };
            unsupported("read_klog", anonymous.read_klog(std::nullopt, 1));
            unsupported("install", anonymous.install({"http://192.0.2.10/none.pkg", "", ""}));
            unsupported("uninstall", anonymous.uninstall("NONE00000"));
            unsupported("install_queue", anonymous.install_queue());
            unsupported("enter_rest_mode", anonymous.enter_rest_mode());
            unsupported("list_saves", anonymous.list_saves(""));
            unsupported("list_files", anonymous.list_files("/"));
            unsupported("notify", anonymous.notify("conformance"));
            std::string all;
            for (const auto& w : wrong) all += (all.empty() ? "" : ", ") + w;
            expect("provider.unsupported_ops", wrong.empty(), "expected notSupported: " + all);

            if (!creds) {
                for (const char* id : {"provider.capabilities", "provider.status", "provider.events"})
                    add(id, Status::Skip, "no device credentials (pairing did not complete)");
                return;
            }
            pv::NovaProvider p(options(true));
            auto caps = p.capabilities();
            if (!caps.ok()) {
                add("provider.capabilities", Status::Fail, pv::error_text(caps.error()));
                for (const char* id : {"provider.status", "provider.events"}) add(id, Status::Skip, "capabilities() failed");
                return;
            }
            // PROVIDER.md "NovaProvider": the manifest's `supported` alone decides the tri-state (no tested list here).
            auto expected = [&](pv::Capability c) {
                const char* bridge = c == pv::Capability::Status ? "system.status" : c == pv::Capability::Events ? "events" : nullptr;
                auto m = bridge ? find_cap(bridge) : std::nullopt;
                return m && m->supported ? pv::Support::Supported : pv::Support::Unsupported;
            };
            std::string why = caps->size() == pv::kAllCapabilities.size() ? "" : "not all ten capabilities reported";
            for (auto c : pv::kAllCapabilities)
                if (caps->count(c) && caps->at(c) != expected(c))
                    why += std::string(why.empty() ? "" : "; ") + std::string(pv::to_string(c)) + " is " +
                           std::string(pv::to_string(caps->at(c))) + ", expected " + std::string(pv::to_string(expected(c)));
            expect("provider.capabilities", why.empty(), why);

            // A capability's operation: ok when usable, notSupported when unsupported, authRequired when not granted.
            auto expect_op = [&](const std::string& id, const char* bridge, const auto& r, const std::string& also) {
                auto m = find_cap(bridge);
                std::string want = !m || !m->supported ? "notSupported" : !m->granted ? "authRequired" : !m->available ? "failed" : "ok";
                expect(id, kind_of(r) == want && also.empty(),
                       std::string("expected ") + want + " (manifest " + bridge + "), got " +
                           (r.ok() ? "ok" : pv::error_text(r.error())) + (also.empty() ? "" : "; " + also));
            };
            auto st = p.status();
            expect_op("provider.status", "system.status", st,
                      st.ok() && st->provider_version != bridge_version
                          ? "provider_version \"" + st->provider_version + "\" is not the hello bridge_version"
                          : "");
            auto sub = p.subscribe({pv::EventKind::Other}, [](const pv::ProviderEvent&) {});
            expect_op("provider.events", "events", sub, sub.ok() && !p.unsubscribe(*sub).ok() ? "unsubscribe() failed" : "");
        } catch (const std::exception& e) {
            add("provider.no_exceptions", Status::Fail, std::string("an exception crossed the interface: ") + e.what());
        } catch (...) {
            add("provider.no_exceptions", Status::Fail, "an exception crossed the interface");
        }
    }

    // An unknown pairing_id is NOT_FOUND and is not a failed authentication (PROTOCOL.md 4.2). With --limits,
    // more attempts than the failed-auth limit allows must all stay NOT_FOUND.
    void unknown_pairing_ids() {
        if (fatal_) return;
        auto s = open();
        if (!s) return;
        auto complete = [&] {
            return call(*s, "auth.pair.complete", {{"pairing_id", "conformance-nonexistent"}, {"proof", std::string(64, '0')}});
        };
        expect_error("pairing.unknown_id", complete(), proto::ErrorCode::NotFound);
        if (!o_.limits) return;
        std::string why;
        for (int i = 2; i <= 6 && why.empty(); ++i) {
            auto r = complete();
            if (!r.is_error(proto::ErrorCode::NotFound)) why = "attempt " + std::to_string(i) + ": " + r.describe();
        }
        expect("limits.unknown_pairing_not_counted", why.empty(), why, "6 unknown pairing ids, all NOT_FOUND");
    }

    void global_checks() {
        if (fatal_) return;
        expect("envelope.server_messages", violations_.empty(),
               std::to_string(violations_.size()) + " invalid message(s), first: " + (violations_.empty() ? "" : violations_[0]));
        expect("events.seq_monotonic", seq_violations_.empty(), join(seq_violations_));
        std::vector<std::string> rv(retry_violations_.begin(), retry_violations_.end());
        expect("errors.retryable_flags", rv.empty(), "retryable differs from PROTOCOL.md 3: " + join(rv),
               std::to_string(errors_seen_) + " error responses checked");
    }

    static std::string join(const std::vector<std::string>& v) {
        std::string out;
        for (const auto& s : v) out += (out.empty() ? "" : ", ") + s;
        return out;
    }

    const Options& o_;
    std::vector<CheckResult> results_;
    bool fatal_ = false;
    std::atomic<bool> idle_open_{false};  // the limits.idle_timeout connection is open
    json login_manifest_;
    long long session_ttl_ms_ = 0;
    std::string draft_why_ = "second pairing did not run";
    std::string draft_code_shown_on_ = "output";
    std::vector<proto::Capability> caps_;
    std::vector<std::string> violations_, seq_violations_;
    std::set<std::string> retry_violations_;
    int errors_seen_ = 0;
};

}  // namespace

std::vector<CheckResult> run(const Options& options) { return Runner(options).run(); }

}  // namespace nova::conformance
