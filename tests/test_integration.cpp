// SPDX-License-Identifier: Apache-2.0
// Client <-> mock Bridge. Runs over the in-process transport, or over real
// loopback TCP/WebSocket when NOVA_TEST_TRANSPORT=tcp.
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <mutex>
#include <thread>

#include "nova/client.hpp"
#include "nova/mock_bridge.hpp"
#include "nova/nova_provider.hpp"
#include "parse.hpp"
#include "socket_util.hpp"
#include "nova/protocol.hpp"
#include "nova_test.hpp"

using namespace nova;
using namespace std::chrono_literals;
namespace proto = nova::protocol;
using nlohmann::json;

namespace {

bool use_tcp() {
    const char* t = std::getenv("NOVA_TEST_TRANSPORT");
    return t && std::string(t) == "tcp";
}

template <typename T>
Result<T> await(Future<T> f, std::chrono::milliseconds timeout = 5s) {
    if (f.wait_for(timeout) != std::future_status::ready) return make_error(ErrorCode::Internal, "test: future timed out");
    return f.get();
}

template <typename Pred>
bool wait_until(Pred p, std::chrono::milliseconds timeout = 5s) {
    auto end = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < end) {
        if (p()) return true;
        std::this_thread::sleep_for(5ms);
    }
    return p();
}

struct Env {
    mock::MockBridge bridge;
    std::uint16_t port = 0;

    explicit Env(mock::MockBridgeConfig cfg = config()) : bridge(std::move(cfg)) {
        if (use_tcp()) {
            auto p = bridge.listen("127.0.0.1", 0);
            if (!p) throw std::runtime_error("listen failed: " + p.error().message);
            port = *p;
        }
    }
    static mock::MockBridgeConfig config() {
        mock::MockBridgeConfig c;
        c.fixtures_dir = NOVA_FIXTURES_DIR;
        c.pairing_code = "246810";
        c.job_step_interval = 20ms;
        c.job_steps = 3;
        return c;
    }
    ConnectionOptions options(std::optional<DeviceCredentials> creds = std::nullopt) {
        ConnectionOptions o;
        o.credentials = std::move(creds);
        o.connect_timeout = 2s;
        o.request_timeout = 2s;
        o.reconnect.initial_delay = 20ms;
        o.reconnect.max_delay = 100ms;
        if (use_tcp()) {
            o.endpoint.port = port;
        } else {
            o.transport_factory = bridge.transport_factory();
        }
        return o;
    }
    std::unique_ptr<ITransport> raw_transport() {
        auto t = use_tcp() ? make_websocket_transport() : bridge.make_transport();
        Endpoint ep;
        ep.port = port;
        if (!t->connect(ep, 2s)) return nullptr;
        return t;
    }
    DeviceCredentials desktop(bool privileged = false) {
        auto s = proto::default_scopes(ClientKind::Desktop);
        if (privileged) s = s.unite(proto::privileged_scopes());
        return bridge.add_device("test-desktop", ClientKind::Desktop, s);
    }
    DeviceCredentials tv() { return bridge.add_device("test-tv", ClientKind::Tv, proto::default_scopes(ClientKind::Tv)); }
};

// Collects events in a thread-safe way.
struct Recorder {
    std::mutex mu;
    std::vector<EventMessage> events;
    EventHandler handler() {
        return [this](const EventMessage& e) {
            std::lock_guard<std::mutex> lock(mu);
            events.push_back(e);
        };
    }
    std::size_t count(const std::string& name) {
        std::lock_guard<std::mutex> lock(mu);
        std::size_t n = 0;
        for (const auto& e : events) n += e.name == name;
        return n;
    }
    std::vector<EventMessage> snapshot() {
        std::lock_guard<std::mutex> lock(mu);
        return events;
    }
};

std::string receive_text(ITransport& t, std::chrono::milliseconds timeout = 2s) {
    std::string out;
    auto end = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < end) {
        auto st = t.receive(out, 50ms);
        if (st == ITransport::RecvStatus::Message) return out;
        if (st == ITransport::RecvStatus::Closed) return "<closed>";
    }
    return "<timeout>";
}

// A raw connection logged in as `creds` (hello and login response consumed); nullptr on failure.
std::unique_ptr<ITransport> raw_login(Env& env, const DeviceCredentials& creds) {
    auto t = env.raw_transport();
    if (!t) return nullptr;
    auto hello = proto::decode_server_message(receive_text(*t));
    if (!hello) return nullptr;
    std::string server_nonce = std::get<proto::Event>(*hello.value).payload["server_nonce"];
    std::string cn = proto::generate_nonce();
    proto::Request login;
    login.id = "l";
    login.method = "auth.login";
    login.params = {{"device_id", creds.device_id}, {"client_nonce", cn},
                    {"proof", *proto::login_proof(creds.device_secret, server_nonce, cn)}};
    if (!t->send(proto::encode(login)) || receive_text(*t).find("\"status\":\"success\"") == std::string::npos)
        return nullptr;
    return t;
}

// A scripted server for client behaviour the mock cannot provoke (forged or hostile answers, PROTOCOL.md L2).
// Connection 1 accepts the login; every later login gets RATE_LIMITED with `login_error_details`.
struct ScriptedBridge final : InProcessServer {
    std::mutex mu;
    std::vector<std::chrono::steady_clock::time_point> opens;
    std::map<std::uint64_t, Peer> peers;
    json login_error_details = json::object();
    std::map<std::string, json> answers;  // method -> response members (status and result or error), any connection

    std::optional<std::uint64_t> on_open(Peer p) override {
        std::lock_guard<std::mutex> lock(mu);
        opens.push_back(std::chrono::steady_clock::now());
        auto id = std::uint64_t(opens.size());
        p.deliver(json{{"protocol", "nova.bridge"}, {"version", "1.0"}, {"type", "event"}, {"event", "hello"},
                       {"event_id", "e-" + std::to_string(id)}, {"schema", "1.0"}, {"ts", "2026-12-12T00:00:00.000Z"},
                       {"seq", id}, {"source", "nova"},
                       {"payload", {{"server_nonce", std::string(32, 'a')}, {"bridge_version", "0"},
                                    {"protocol_versions", {"1.0"}}, {"provider", "x"}}}}
                      .dump());
        peers[id] = p;
        return id;
    }
    void on_message(std::uint64_t id, const std::string& text) override {
        auto req = json::parse(text);
        json resp = {{"protocol", "nova.bridge"}, {"version", "1.0"}, {"id", req["id"]}};
        Peer p;
        {
            std::lock_guard<std::mutex> lock(mu);
            p = peers[id];
            if (auto a = answers.find(req.value("method", "")); a != answers.end()) {
                resp.update(a->second);
            } else if (id == 1) {
                resp["status"] = "success";
                resp["result"] = {{"session_expires_in_ms", 3600000}, {"granted_scopes", json::array()},
                                  {"capabilities", json::array()}};
            } else {
                resp["status"] = "error";
                resp["error"] = {{"code", "RATE_LIMITED"}, {"message", "x"}, {"retryable", true},
                                 {"details", login_error_details}};
            }
        }
        p.deliver(resp.dump());
    }
    void on_close(std::uint64_t) override {}
    Peer first() {
        std::lock_guard<std::mutex> lock(mu);
        return peers[1];
    }
    std::vector<std::chrono::steady_clock::time_point> opened() {
        std::lock_guard<std::mutex> lock(mu);
        return opens;
    }
    ConnectionOptions options() {
        ConnectionOptions o;
        o.credentials = DeviceCredentials{"dev-x", std::string(64, 'b')};
        o.transport_factory = [this] { return make_inprocess_transport(*this); };
        o.connect_timeout = 1s;
        o.request_timeout = 1s;
        o.reconnect.initial_delay = 10ms;
        o.reconnect.max_delay = 20ms;
        return o;
    }
};

}  // namespace

TEST_CASE(retry_after_is_untrusted_and_honoured) {
    {
        // A non-integer retry_after_ms used to throw on the I/O thread and abort the process.
        ScriptedBridge s;
        s.login_error_details = {{"retry_after_ms", "soon"}};
        Client c;
        REQUIRE(c.connect(s.options()));
        s.first().close();
        CHECK(wait_until([&] { return s.opened().size() >= 4; }, 3s));
        c.disconnect();
    }
    // An integer is honoured: reconnect attempts are at least that far apart (backoff alone is 10..20 ms).
    ScriptedBridge s;
    s.login_error_details = {{"retry_after_ms", 300}};
    Client c;
    REQUIRE(c.connect(s.options()));
    s.first().close();
    REQUIRE(wait_until([&] { return s.opened().size() >= 4; }, 5s));
    c.disconnect();
    auto t = s.opened();
    CHECK(t[2] - t[1] >= 280ms);
    CHECK(t[3] - t[2] >= 280ms);
}

TEST_CASE(revocation_notice_stops_the_client) {
    // PROTOCOL.md 4.2: an id-null UNAUTHENTICATED before the close means revoked; the client does not reconnect
    // (here a reconnect would even find a server that answers).
    ScriptedBridge s;
    Client c;
    REQUIRE(c.connect(s.options()));
    auto p = s.first();
    p.deliver(R"({"protocol":"nova.bridge","version":"1.0","id":null,"status":"error",)"
              R"("error":{"code":"UNAUTHENTICATED","message":"device revoked","retryable":false,"details":{}}})");
    p.close();
    CHECK(wait_until([&] { return c.state() == ConnectionState::Disconnected; }));
    std::this_thread::sleep_for(200ms);
    CHECK(s.opened().size() == 1u);
}

TEST_CASE(address_key_rule) {
    // PROTOCOL.md 4.3: the IP without port; IPv6 by its /64; IPv4-mapped IPv6 as IPv4.
    CHECK(nova::detail::address_key("192.0.2.7") == "192.0.2.7");
    CHECK(nova::detail::address_key("::ffff:192.0.2.7") == "192.0.2.7");
    CHECK(nova::detail::address_key("2001:db8:1:2:3:4:5:6") == "2001:db8:1:2::/64");
    CHECK(nova::detail::address_key("2001:db8:1:2:ffff::1") == "2001:db8:1:2::/64");
}

TEST_CASE(login_rate_limit_comes_before_params) {
    // PROTOCOL.md 3.1 step 10: an address over the failed-auth limit gets RATE_LIMITED even for bad params.
    Env env;
    auto creds = env.desktop();
    auto t = env.raw_transport();
    REQUIRE(t);
    receive_text(*t);
    proto::Request r;
    r.method = "auth.login";
    for (int i = 0; i < 5; ++i) {
        r.id = "f" + std::to_string(i);
        r.params = {{"device_id", creds.device_id}, {"client_nonce", proto::generate_nonce()}, {"proof", std::string(64, 'e')}};
        REQUIRE(t->send(proto::encode(r)));
        CHECK(receive_text(*t).find("UNAUTHENTICATED") != std::string::npos);
    }
    r.id = "bad-params";
    r.params = json::object();
    REQUIRE(t->send(proto::encode(r)));
    CHECK(receive_text(*t).find("RATE_LIMITED") != std::string::npos);
}

TEST_CASE(held_call_past_its_deadline_is_never_sent) {
    Env env;
    env.bridge.set_method_delay("auth.login", 600ms);
    auto creds = env.desktop();
    Client c;
    REQUIRE(c.connect(env.options()));
    auto lf = c.login(creds);
    CallOptions quick;
    quick.timeout = 100ms;
    auto af = c.call("profiles.apply", {{"id", "quiet"}}, quick);
    CHECK(await(std::move(af)).code() == ErrorCode::DeadlineExceeded);
    REQUIRE(await(std::move(lf)));
    std::this_thread::sleep_for(200ms);
    auto list = await(c.call("profiles.list", json::object()));
    REQUIRE(list);
    CHECK((*list)["active_profile"] == "default");  // the timed-out apply was never sent
}

TEST_CASE(pairing_then_login) {
    Env env;
    Client c;
    REQUIRE(c.connect(env.options()));
    CHECK(c.state() == ConnectionState::Connected);
    REQUIRE(c.hello().has_value());
    CHECK(proto::is_lower_hex(c.hello()->server_nonce, 32));

    // Pre-login: reduced getInfo, everything else UNAUTHENTICATED.
    auto info = await(c.system().get_info());
    REQUIRE(info);
    CHECK(!info->firmware.has_value());
    CHECK(!info->provider.has_value());
    CHECK(await(c.system().get_status()).code() == ErrorCode::Unauthenticated);

    auto ticket = await(c.pair_begin("test tv app", ClientKind::Tv));
    REQUIRE(ticket);
    CHECK(env.bridge.pending_pairing_code() == std::optional<std::string>("246810"));
    // A second pairing while one is pending is refused, with the time left (PROTOCOL.md 4.2). The client
    // does not wait and retry on its own: CONFLICT is not retryable (PROTOCOL.md 3).
    auto asked = std::chrono::steady_clock::now();
    auto busy = await(c.pair_begin("other", ClientKind::Tv));
    CHECK(std::chrono::steady_clock::now() - asked < 1s);
    CHECK(busy.code() == ErrorCode::Conflict);
    CHECK(!busy.error().retryable);
    CHECK(busy.error().details.value("retry_after_ms", 0LL) > 1000);
    auto wrong = await(c.pair_complete(*ticket, "000000"));
    CHECK(wrong.code() == ErrorCode::Unauthenticated);
    auto paired = await(c.pair_complete(*ticket, "246810"));
    REQUIRE(paired);
    CHECK(paired->granted_scopes == proto::default_scopes(ClientKind::Tv));
    CHECK(proto::is_lower_hex(paired->credentials.device_secret, 64));

    auto login = await(c.login(paired->credentials));
    REQUIRE(login);
    CHECK(c.state() == ConnectionState::Authenticated);
    CHECK(!login->capabilities.empty());
    auto cap = c.capability("telemetry.metrics");
    REQUIRE(cap.has_value());
    CHECK(cap->usable());
    auto plugins_manage = c.capability("plugins.manage");
    REQUIRE(plugins_manage.has_value());
    CHECK(!plugins_manage->granted);
    // Second login on the same connection is a conflict.
    CHECK(await(c.login(paired->credentials)).code() == ErrorCode::Conflict);

    auto full = await(c.system().get_info());
    REQUIRE(full);
    CHECK(full->firmware.has_value());
    CHECK(full->provider.has_value());

    // The stored credentials log in directly on a new connection.
    Client c2;
    REQUIRE(c2.connect(env.options(paired->credentials)));
    CHECK(c2.state() == ConnectionState::Authenticated);
    CHECK(await(c2.system().get_status()));
}

TEST_CASE(pairing_three_failures_cancel) {
    Env env;
    Client c;
    REQUIRE(c.connect(env.options()));
    auto ticket = await(c.pair_begin("x", ClientKind::Desktop, ScopeSet{Scope::ReadSystem, Scope::AdminOperations}));
    REQUIRE(ticket);
    for (int i = 0; i < 3; ++i) CHECK(await(c.pair_complete(*ticket, "111111")).code() == ErrorCode::Unauthenticated);
    CHECK(await(c.pair_complete(*ticket, "246810")).code() == ErrorCode::NotFound);
    // Privileged scopes are not granted without console approval.
    auto t2 = await(c.pair_begin("x", ClientKind::Desktop, ScopeSet{Scope::ReadSystem, Scope::AdminOperations}));
    REQUIRE(t2);
    auto p = await(c.pair_complete(*t2, "246810"));
    REQUIRE(p);
    CHECK(p->granted_scopes == ScopeSet{Scope::ReadSystem});
}

TEST_CASE(closing_the_connection_cancels_its_pairing) {
    Env env;
    Client b;
    REQUIRE(b.connect(env.options()));
    {
        Client a;
        REQUIRE(a.connect(env.options()));
        REQUIRE(await(a.pair_begin("first", ClientKind::Tv)));
        CHECK(await(b.pair_begin("second", ClientKind::Tv)).code() == ErrorCode::Conflict);
    }  // a disconnects
    CHECK(wait_until([&] { return !env.bridge.pending_pairing_code(); }));
    CHECK(await(b.pair_begin("second", ClientKind::Tv)));
}

// PROTOCOL.md 10.7: with the output closed, the code is on the screen only and approves nothing that is privileged.
TEST_CASE(closed_output_shows_the_code_on_the_screen) {
    std::mutex mu;
    std::string code, asked = "nothing shown";
    int printed = 0;
    auto cfg = Env::config();
    cfg.pairing_code.reset();
    cfg.output_closed = true;
    cfg.on_pairing_code = [&](const std::string&, const std::string&) { ++printed; };
    cfg.on_screen_code = [&](const std::string& c, const std::string& client, const std::vector<std::string>& scopes) {
        std::lock_guard<std::mutex> lock(mu);
        code = c;
        asked = client + (scopes.empty() ? "" : " approves " + scopes[0]);
    };
    Env env(cfg);
    Client c;
    REQUIRE(c.connect(env.options()));
    auto ticket = await(c.pair_begin("OrbisLink TV", ClientKind::Tv,
                                     ScopeSet{Scope::ReadSystem, Scope::NotifyConsole, Scope::ReadKernelLog}));
    REQUIRE(ticket);
    CHECK_EQ(ticket->code_shown_on, "screen");
    CHECK_EQ(asked, "OrbisLink TV");
    CHECK_EQ(printed, 0);
    auto p = await(c.pair_complete(*ticket, code));
    REQUIRE(p);
    CHECK(p->granted_scopes == ScopeSet({Scope::ReadSystem, Scope::NotifyConsole}));

    // No screen either: refused, and no pairing is left behind.
    cfg.on_screen_code = nullptr;
    Env none(cfg);
    Client d;
    REQUIRE(d.connect(none.options()));
    CHECK(await(d.pair_begin("x", ClientKind::Tv)).code() == ErrorCode::CapabilityUnavailable);
    CHECK(!none.bridge.pending_pairing_code());
}

TEST_CASE(codes_on_the_screen_are_limited) {
    int shown = 0;
    auto cfg = Env::config();
    cfg.output_closed = true;
    cfg.on_screen_code = [&](const std::string&, const std::string&, const std::vector<std::string>&) { ++shown; };
    Env env(cfg);
    // Three mistypes, then a new code: never stopped.
    {
        Client c;
        REQUIRE(c.connect(env.options()));
        auto t = await(c.pair_begin("x", ClientKind::Tv));
        REQUIRE(t);
        for (int i = 0; i < 3; ++i) CHECK(await(c.pair_complete(*t, "111111")).code() == ErrorCode::Unauthenticated);
        t = await(c.pair_begin("x", ClientKind::Tv));
        REQUIRE(t);
        CHECK(await(c.pair_complete(*t, "246810")));
    }
    Client c;  // a new connection does not reset the count
    REQUIRE(c.connect(env.options()));
    auto t = await(c.pair_begin("x", ClientKind::Tv));
    REQUIRE(t);
    CHECK(await(c.pair_complete(*t, "246810")));
    auto over = await(c.pair_begin("x", ClientKind::Tv));
    CHECK(over.code() == ErrorCode::RateLimited);
    const auto wait = over.error().details.value("retry_after_ms", 0);
    CHECK(wait > 50'000 && wait <= 60'000);
    CHECK_EQ(shown, 3);
    CHECK(!env.bridge.pending_pairing_code());
}

// A protocol 1.0 client, written out: it knows nothing of code_shown_on and types the six digits it is given.
TEST_CASE(old_client_pairs_with_either_output) {
    for (bool closed : {false, true}) {
        std::string code;
        auto cfg = Env::config();
        cfg.pairing_code.reset();
        cfg.output_closed = closed;
        cfg.on_pairing_code = [&](const std::string& c, const std::string&) { if (!closed) code = c; };
        cfg.on_screen_code = [&](const std::string& c, const std::string&, const std::vector<std::string>&) { if (closed) code = c; };
        Env env(cfg);
        auto t = env.raw_transport();
        REQUIRE(t);
        CHECK_EQ(json::parse(receive_text(*t)).value("event", ""), "hello");
        const std::string cn(32, 'a');
        REQUIRE(t->send(R"({"protocol":"nova.bridge","version":"1.0","id":"1","method":"auth.pair.begin","params":)"
                        R"({"client_name":"old","client_kind":"tv","requested_scopes":[],"client_nonce":")" + cn + "\"}}"));
        const auto begin = json::parse(receive_text(*t));
        REQUIRE(begin.value("status", "") == "success");
        const auto& r = begin["result"];
        const std::string pid = r["pairing_id"];
        REQUIRE(t->send(R"({"protocol":"nova.bridge","version":"1.0","id":"2","method":"auth.pair.complete","params":{"pairing_id":")" +
                        pid + R"(","proof":")" + proto::pairing_proof(code, pid, cn) + "\"}}"));
        const auto done = json::parse(receive_text(*t));
        CHECK_EQ(done.value("status", ""), "success");
        CHECK(done["result"].contains("device_secret"));
    }
}

TEST_CASE(client_name_counts_code_points_and_is_shown_safely) {
    auto cfg = Env::config();
    std::mutex mu;
    std::string shown;
    cfg.on_pairing_code = [&](const std::string&, const std::string& name) {
        std::lock_guard<std::mutex> lock(mu);
        shown = name;
    };
    Env env(cfg);
    std::string a64;
    for (int i = 0; i < 64; ++i) a64 += "\xc3\xa3";  // 64 code points, 128 bytes
    {
        Client c;
        REQUIRE(c.connect(env.options()));
        CHECK(await(c.pair_begin(a64 + "\xc3\xa3", ClientKind::Tv)).code() == ErrorCode::InvalidRequest);
        REQUIRE(await(c.pair_begin(a64, ClientKind::Tv)));
        std::lock_guard<std::mutex> lock(mu);
        CHECK(shown == a64);
    }
    CHECK(wait_until([&] { return !env.bridge.pending_pairing_code(); }));
    Client c;
    REQUIRE(c.connect(env.options()));
    // ESC, CR/LF and a right-to-left override are removed before the name reaches the local output.
    REQUIRE(await(c.pair_begin("tv\x1b[2J\r\n\xe2\x80\xae" "box", ClientKind::Tv)));
    std::lock_guard<std::mutex> lock(mu);
    CHECK(shown == "tv[2Jbox");
}

TEST_CASE(calls_made_during_login_wait_for_it) {
    // PROTOCOL.md 4.3: nothing is sent between auth.login and its response; the client holds such calls.
    Env env;
    auto creds = env.desktop();
    Client c;
    REQUIRE(c.connect(env.options()));
    auto lf = c.login(creds);
    auto gf = c.system().get_info();
    auto sf = c.system().get_status();
    REQUIRE(await(std::move(lf)));
    auto info = await(std::move(gf));
    REQUIRE(info);
    CHECK(info->firmware.has_value());  // sent signed, after the login
    CHECK(await(std::move(sf)));
    CHECK(c.state() == ConnectionState::Authenticated);
    CHECK(env.bridge.connection_count() == 1u);
    // After a failed login the held calls go out unsigned, as before login.
    Client d;
    REQUIRE(d.connect(env.options()));
    auto bad = d.login(DeviceCredentials{"dev-unknown", std::string(64, 'a')});
    auto pre = d.system().get_info();
    CHECK(await(std::move(bad)).code() == ErrorCode::Unauthenticated);
    auto reduced = await(std::move(pre));
    REQUIRE(reduced);
    CHECK(!reduced->firmware.has_value());
}

TEST_CASE(login_timeout_closes_instead_of_sending_unsigned) {
    // API.md: when login() times out its outcome is unknown; the held calls fail, they are not sent unsigned.
    Env env;
    env.bridge.set_method_delay("auth.login", 1000ms);
    auto creds = env.desktop();
    Client c;
    auto o = env.options();
    o.request_timeout = 200ms;
    o.reconnect.enabled = false;
    REQUIRE(c.connect(o));
    auto lf = c.login(creds);
    CallOptions longer;
    longer.timeout = 3s;
    auto gf = c.call("system.getInfo", json::object(), longer);
    CHECK(await(std::move(lf)).code() == ErrorCode::DeadlineExceeded);
    auto g = await(std::move(gf));
    CHECK(g.code() == ErrorCode::TransportError);
    CHECK(!g.ok() && g.error().retryable);
    CHECK(c.state() == ConnectionState::Disconnected);
    CHECK(wait_until([&] { return env.bridge.connection_count() == 0u; }));
}

TEST_CASE(close_unblocks_a_pending_receive) {
    // transport.hpp: close() from another thread ends a pending receive(), on every platform.
    Env env;
    auto t = env.raw_transport();
    REQUIRE(t);
    receive_text(*t);  // hello
    auto start = std::chrono::steady_clock::now();
    std::thread reader([&] {
        std::string out;
        (void)t->receive(out, 10s);
    });
    std::this_thread::sleep_for(100ms);
    t->close();
    reader.join();
    CHECK(std::chrono::steady_clock::now() - start < 3s);
}

TEST_CASE(prelogin_idle_timeout) {
    // PROTOCOL.md 1: closed without a login in time, except while the connection's pairing is live.
    auto cfg = Env::config();
    cfg.prelogin_timeout = 300ms;
    cfg.pairing_ttl = 1000ms;
    Env env(cfg);
    auto idle = env.raw_transport();
    auto pairing = env.raw_transport();
    REQUIRE(idle);
    REQUIRE(pairing);
    receive_text(*idle);
    receive_text(*pairing);
    proto::Request r;
    r.id = "p";
    r.method = "auth.pair.begin";
    r.params = {{"client_name", "x"}, {"client_kind", "tv"}, {"client_nonce", proto::generate_nonce()}};
    REQUIRE(pairing->send(proto::encode(r)));
    CHECK(receive_text(*pairing).find("\"status\":\"success\"") != std::string::npos);
    Client logged_in;
    REQUIRE(logged_in.connect(env.options(env.tv())));
    CHECK(receive_text(*idle) == "<closed>");
    r.id = "i";
    r.method = "system.getInfo";
    r.params = json::object();
    REQUIRE(pairing->send(proto::encode(r)));  // still open: its pairing is live
    CHECK(receive_text(*pairing).find("\"status\":\"success\"") != std::string::npos);
    CHECK(receive_text(*pairing, 3s) == "<closed>");  // pairing over, then the timeout again
    CHECK(logged_in.state() == ConnectionState::Authenticated);
}

TEST_CASE(connection_limit_answers_503) {
    auto cfg = Env::config();
    cfg.max_connections = 8;
    Env env(cfg);
    if (!use_tcp()) {  // the in-process transport refuses without an HTTP status
        std::vector<std::unique_ptr<ITransport>> open;
        for (int i = 0; i < 8; ++i) {
            open.push_back(env.raw_transport());
            REQUIRE(open.back());
        }
        CHECK(!env.raw_transport());
        open.pop_back();
        CHECK(env.raw_transport() != nullptr);
        return;
    }
    std::vector<std::unique_ptr<ITransport>> held;
    for (int i = 0; i < 8; ++i) {
        held.push_back(env.raw_transport());
        REQUIRE(held.back());
    }
    CHECK(wait_until([&] { return env.bridge.connection_count() == 8u; }));
    Endpoint ep;
    ep.port = env.port;
    auto r = make_websocket_transport()->connect(ep, 2s);
    CHECK(r.code() == ErrorCode::TransportError);
    CHECK(r.error().details.value("http_status", 0) == 503);
    CHECK(r.error().details.value("retry_after_ms", 0LL) == 1000);
    // PROVIDER.md 6: a full Bridge is unreachable (retry later), not "not a NOVA Bridge".
    provider::NovaProviderOptions po;
    po.endpoint = env.options().endpoint;
    po.timeout = 2s;
    provider::NovaProvider nova(po);
    auto d = nova.detect();
    REQUIRE(!d.ok());
    CHECK(d.error().kind == provider::ErrorKind::Unreachable);
    CHECK(d.error().retryable);
    held.pop_back();
    CHECK(wait_until([&] { return env.bridge.connection_count() == 7u; }));
    CHECK(make_websocket_transport()->connect(ep, 2s));
}

TEST_CASE(no_randomness_placeholder_hello) {
    if (use_tcp()) return;  // the client's own WebSocket handshake needs randomness too
    Env env;
    auto creds = env.desktop();
    proto::set_random_source([](void*, std::size_t) { return false; });
    auto t = env.raw_transport();
    proto::set_random_source({});
    REQUIRE(t);
    auto hello = proto::decode_server_message(receive_text(*t));
    REQUIRE(hello);
    CHECK(std::get<proto::Event>(*hello.value).payload["server_nonce"] == std::string(32, '0'));
    proto::Request r;
    r.id = "p";
    r.method = "auth.pair.begin";
    r.params = {{"client_name", "x"}, {"client_kind", "tv"}, {"client_nonce", proto::generate_nonce()}};
    REQUIRE(t->send(proto::encode(r)));
    auto resp = receive_text(*t);
    CHECK(resp.find("CAPABILITY_UNAVAILABLE") != std::string::npos);
    CHECK(resp.find("\"retryable\":true") != std::string::npos);
    // A correct proof over the placeholder is still refused.
    std::string cn = proto::generate_nonce();
    r.id = "l";
    r.method = "auth.login";
    r.params = {{"device_id", creds.device_id}, {"client_nonce", cn},
                {"proof", *proto::login_proof(creds.device_secret, std::string(32, '0'), cn)}};
    REQUIRE(t->send(proto::encode(r)));
    CHECK(receive_text(*t).find("CAPABILITY_UNAVAILABLE") != std::string::npos);
}

TEST_CASE(job_results_follow_the_starting_scope) {
    // PROTOCOL.md 7: job state is visible with READ_SYSTEM; the result and jobs.cancel need the starter's scope.
    auto cfg = Env::config();
    cfg.job_step_interval = 300ms;
    Env env(cfg);
    Recorder starter_events, reader_events;  // declared before the clients: handlers must outlive them
    Client starter, reader, canceller;
    REQUIRE(starter.connect(env.options(env.desktop(true))));
    REQUIRE(reader.connect(env.options(env.bridge.add_device("ro", ClientKind::Tv, ScopeSet{Scope::ReadSystem}))));
    REQUIRE(canceller.connect(env.options(env.desktop())));  // MANAGE_JOBS, no MANAGE_PLUGINS
    auto plug = await(starter.call("plugins.setEnabled", {{"id", "sample.overlay"}, {"enabled", false}}));
    REQUIRE(plug);
    std::string plug_id = (*plug)["job_id"];
    CHECK(await(canceller.call("jobs.cancel", {{"job_id", plug_id}})).code() == ErrorCode::PermissionDenied);
    REQUIRE(await(starter.subscribe({"job.*"}, starter_events.handler())));
    REQUIRE(await(reader.subscribe({"job.*"}, reader_events.handler())));
    auto report = await(starter.call("diagnostics.getReport", json::object()));
    REQUIRE(report);
    std::string id = (*report)["job_id"];
    CHECK(wait_until([&] {
        auto j = await(starter.call("jobs.get", {{"job_id", id}}));
        return j && (*j)["state"] == "completed" && j->contains("result");
    }, 10s));
    auto seen = await(reader.call("jobs.get", {{"job_id", id}}));
    REQUIRE(seen);
    CHECK((*seen)["state"] == "completed");
    CHECK(!seen->contains("result"));
    auto listed = await(reader.call("jobs.list", json::object()));
    REQUIRE(listed);
    for (const auto& j : (*listed)["jobs"]) CHECK(!j.contains("result"));
    auto completed = [&](Recorder& r) -> std::optional<EventMessage> {
        for (const auto& e : r.snapshot())
            if (e.name == "job.completed" && e.correlation_id == id) return e;
        return std::nullopt;
    };
    CHECK(wait_until([&] { return completed(starter_events) && completed(reader_events); }));
    CHECK(completed(starter_events) && completed(starter_events)->payload.contains("result"));
    CHECK(completed(reader_events) && !completed(reader_events)->payload.contains("result"));
}

TEST_CASE(bad_credentials) {
    Env env;
    auto creds = env.tv();
    creds.device_secret[0] = creds.device_secret[0] == 'a' ? 'b' : 'a';
    Client c;
    auto r = c.connect(env.options(creds));
    CHECK(r.code() == ErrorCode::Unauthenticated);
    CHECK(c.state() == ConnectionState::Disconnected);
    creds.device_secret = "short";
    CHECK(c.connect(env.options(creds)).code() == ErrorCode::InvalidRequest);
    auto unknown = DeviceCredentials{"dev-unknown", std::string(64, 'a')};
    CHECK(c.connect(env.options(unknown)).code() == ErrorCode::Unauthenticated);
}

TEST_CASE(permission_denied_for_tv) {
    Env env;
    Client c;
    REQUIRE(c.connect(env.options(env.tv())));
    CHECK(await(c.jobs().cancel("job-1")).code() == ErrorCode::PermissionDenied);
    CHECK(await(c.plugins().set_enabled("sample.overlay", false)).code() == ErrorCode::PermissionDenied);
    CHECK(await(c.devices().list()).code() == ErrorCode::PermissionDenied);
    CHECK(await(c.profiles().apply("quiet")).code() == ErrorCode::PermissionDenied);
    auto err = await(c.call("auth.devices.revoke", {{"device_id", "x"}}));
    CHECK(err.code() == ErrorCode::PermissionDenied);
    CHECK(!err.error().retryable);
    // Reads still work.
    CHECK(await(c.telemetry().get_metrics()));
}

TEST_CASE(self_revoke_needs_no_admin) {
    Env env;
    auto creds = env.tv();  // default TV scopes: no ADMIN_OPERATIONS
    Client c;
    REQUIRE(c.connect(env.options(creds)));
    CHECK(await(c.devices().revoke(env.desktop().device_id)).code() == ErrorCode::PermissionDenied);
    auto r = await(c.call("auth.devices.revoke", {{"device_id", creds.device_id}}));
    REQUIRE(r);
    CHECK(*r == json({{"revoked", creds.device_id}}));
    CHECK(wait_until([&] { return c.state() == ConnectionState::Disconnected; }));
    Client again;
    CHECK(again.connect(env.options(creds)).code() == ErrorCode::Unauthenticated);
}

TEST_CASE(forward_compatible_scopes) {
    Env env;
    Client c;
    REQUIRE(c.connect(env.options()));
    // PROTOCOL.md 4.1: a scope name from a newer minor is ignored, not an error.
    PairingTicket ticket{"", proto::generate_nonce(), 0};
    auto begin = await(c.call("auth.pair.begin", {{"client_name", "future app"}, {"client_kind", "tv"},
                                                  {"requested_scopes", {"READ_SYSTEM", "FUTURE_SCOPE"}},
                                                  {"client_nonce", ticket.client_nonce}}));
    REQUIRE(begin);
    ticket.pairing_id = begin->at("pairing_id").get<std::string>();
    auto paired = await(c.pair_complete(ticket, "246810"));
    REQUIRE(paired);
    CHECK(paired->granted_scopes == ScopeSet{Scope::ReadSystem});

    // PROTOCOL.md 9: a capability that needs an unknown scope is skipped; unknown granted names are ignored.
    json manifest = json::array(
        {{{"id", "system.info"}, {"supported", true}, {"available", true}, {"permission_required", "READ_SYSTEM"},
          {"granted", true}, {"provider", "mock"}, {"platforms", json::array()}, {"limitations", json::array()},
          {"version", "1.0"}},
         {{"id", "future.thing"}, {"supported", true}, {"available", true}, {"permission_required", "FUTURE_SCOPE"},
          {"granted", false}, {"provider", "mock"}, {"platforms", json::array()}, {"limitations", json::array()},
          {"version", "1.1"}}});
    auto caps = detail::parse_capabilities(manifest);
    REQUIRE(caps.size() == 1u);
    CHECK_EQ(caps[0].id, "system.info");
    manifest[1]["supported"] = "yes";  // still malformed: rejected
    bool threw = false;
    try {
        detail::parse_capabilities(manifest);
    } catch (const std::exception&) {
        threw = true;
    }
    CHECK(threw);
    CHECK(detail::parse_scopes(json{"READ_SYSTEM", "FUTURE_SCOPE"}) == ScopeSet{Scope::ReadSystem});
}

TEST_CASE(client_fails_closed_without_randomness) {
    Env env;
    auto creds = env.desktop();
    Client c;
    REQUIRE(c.connect(env.options()));  // anonymous: the mock needed randomness for its hello
    proto::set_random_source([](void*, std::size_t) { return false; });
    auto ticket = await(c.pair_begin("no rng", ClientKind::Tv));
    auto login = await(c.login(creds));
    proto::set_random_source(nullptr);
    CHECK(ticket.code() == ErrorCode::Internal);
    CHECK(login.code() == ErrorCode::Internal);
    CHECK(!env.bridge.pending_pairing_code().has_value());  // nothing reached the Bridge
    CHECK(await(c.login(creds)));                             // works again with a working source
}

TEST_CASE(subscription_limit) {
    Env env;
    Client c;
    REQUIRE(c.connect(env.options(env.desktop())));
    auto patterns = [](int from, int n) {
        json a = json::array();
        for (int i = from; i < from + n; ++i) a.push_back("x.p" + std::to_string(i));
        return a;
    };
    REQUIRE(await(c.call("events.subscribe", {{"events", patterns(0, 32)}})));
    REQUIRE(await(c.call("events.subscribe", {{"events", patterns(32, 8)}})));
    // PROTOCOL.md 8: at most 64 patterns per connection; a subscribe that would exceed it changes nothing.
    CHECK(await(c.call("events.subscribe", {{"events", patterns(40, 30)}})).code() == ErrorCode::InvalidRequest);
    auto now = await(c.call("events.unsubscribe", {{"events", {"not.subscribed"}}}));
    REQUIRE(now);
    CHECK_EQ(now->at("subscribed").size(), 40u);
    CHECK(await(c.call("events.subscribe", {{"events", patterns(40, 24)}})));
}

TEST_CASE(capability_unsupported_and_unavailable) {
    Env env;
    Capability cap;
    cap.id = "telemetry.metrics";
    cap.supported = false;
    cap.permission_required = Scope::ReadTelemetry;
    cap.provider = "mock";
    env.bridge.set_capability(cap);
    Client c;
    REQUIRE(c.connect(env.options(env.desktop())));
    // Typed API: rejected locally from the negotiated manifest.
    CHECK(await(c.telemetry().get_metrics()).code() == ErrorCode::CapabilityUnsupported);
    // Generic call goes to the Bridge, which answers the same (no fake success).
    CHECK(await(c.call("telemetry.getMetrics")).code() == ErrorCode::CapabilityUnsupported);

    cap.id = "games.library";
    cap.supported = true;
    cap.available = false;
    cap.permission_required = Scope::ReadLibrary;
    env.bridge.set_capability(cap);
    auto r = await(c.games().get_library());
    CHECK(r.code() == ErrorCode::CapabilityUnavailable);
    CHECK(!r && r.error().retryable);
}

// Draft 1.2 (PROTOCOL.md 10.6).
TEST_CASE(storage_space) {
    Env env;
    Client c;
    REQUIRE(c.connect(env.options(env.desktop())));
    CHECK(c.capability("storage.space")->usable());
    auto in = await(c.storage().get_space("internal"));
    REQUIRE(in);
    CHECK(in->available && in->free_bytes == 123456789012u && in->total_bytes == 987654321098u);
    auto full = await(c.storage().get_space("external"));  // there and full, over 16 TB
    REQUIRE(full);
    CHECK(full->available && full->free_bytes == 0u && full->total_bytes == 18000207937536u);
    auto absent = await(c.storage().get_space("usb7"));
    REQUIRE(absent);
    CHECK(!absent->available && !absent->free_bytes && !absent->total_bytes);
    auto failed = await(c.storage().get_space("usb1"));
    CHECK(failed.code() == ErrorCode::CapabilityUnavailable && failed.error().retryable);
    for (const json& bad : {json::object(), json{{"disk", "/user"}}, json{{"disk", "usb8"}}, json{{"disk", 0}}, json{{"disk", nullptr}}}) {
        auto r = await(c.call("storage.getSpace", bad));
        CHECK(r.code() == ErrorCode::InvalidRequest);
        CHECK(r.error().message.find("/user") == std::string::npos);
    }
    // A drive pulled out while connected; the largest number the format allows.
    env.bridge.set_disks({{"usb7", {{"free_bytes", INT64_MAX}, {"total_bytes", INT64_MAX}}}});
    CHECK(!await(c.storage().get_space("usb0"))->available);
    CHECK(await(c.storage().get_space("usb7"))->free_bytes == std::uint64_t(INT64_MAX));
    CHECK(await(c.storage().get_space("internal")).code() == ErrorCode::CapabilityUnavailable);  // never absent
    // Turned off on the console, as every console is until its config says otherwise.
    Capability off = *c.capability("storage.space");
    off.supported = off.available = false;
    env.bridge.set_capability(off);
    Client c2;
    REQUIRE(c2.connect(env.options(env.desktop())));
    CHECK(await(c2.storage().get_space("internal")).code() == ErrorCode::CapabilityUnsupported);
    CHECK(await(c2.call("storage.getSpace", {{"disk", "internal"}})).code() == ErrorCode::CapabilityUnsupported);
    CHECK(await(c2.telemetry().get_metrics()));
}

// A Bridge from before the method, and one that breaks the format.
TEST_CASE(storage_space_from_other_bridges) {
    ScriptedBridge b;
    Client c;
    REQUIRE(c.connect(b.options()));
    CHECK(!c.capability("storage.space"));
    auto answer = [&](json members) {
        std::lock_guard<std::mutex> lock(b.mu);
        b.answers["storage.getSpace"] = std::move(members);
    };
    answer({{"status", "error"}, {"error", {{"code", "METHOD_NOT_FOUND"}, {"message", "x"}, {"retryable", false}}}});
    CHECK(await(c.storage().get_space("internal")).code() == ErrorCode::MethodNotFound);
    // A name outside the list is refused here: the Bridge would have said METHOD_NOT_FOUND.
    for (const char* bad : {"", "/user", "../usb0", "usb8", "Internal"})
        CHECK(await(c.storage().get_space(bad)).code() == ErrorCode::InvalidRequest);
    auto success = [&](json result) { answer({{"status", "success"}, {"result", std::move(result)}}); };
    success({{"disk", "internal"}, {"available", true}, {"free_bytes", 5}, {"total_bytes", 5}, {"new_member", 1}});
    CHECK(await(c.storage().get_space("internal"))->total_bytes == 5u);
    success({{"disk", "usb0"}, {"available", false}, {"free_bytes", 0}, {"total_bytes", 0}});
    CHECK(!await(c.storage().get_space("usb0"))->free_bytes);
    for (const json& wrong : {json{{"disk", "usb0"}, {"available", true}, {"free_bytes", 1}, {"total_bytes", 2}},
                              json{{"disk", "internal"}, {"available", true}, {"free_bytes", 3}, {"total_bytes", 2}},
                              json{{"disk", "internal"}, {"available", true}, {"free_bytes", -1}, {"total_bytes", 2}},
                              json{{"disk", "internal"}, {"available", true}, {"free_bytes", 1.5}, {"total_bytes", 2}},
                              json{{"disk", "internal"}, {"available", true}, {"free_bytes", 1}, {"total_bytes", std::uint64_t(INT64_MAX) + 1}},
                              json{{"disk", "internal"}, {"available", true}, {"free_bytes", 1}},
                              json{{"disk", "internal"}, {"available", true}},
                              json{{"disk", "internal"}, {"available", false}},
                              json{{"disk", "internal"}}}) {
        success(wrong);
        CHECK(await(c.storage().get_space("internal")).code() == ErrorCode::ProtocolError);
    }
}

// Draft 1.2 (PROTOCOL.md 10.8).
TEST_CASE(remote_play_registration) {
    std::mutex mu;
    std::vector<std::string> screen, logs;
    auto cfg = Env::config();
    cfg.on_notice = [&](const std::string& shown) {
        std::lock_guard<std::mutex> lock(mu);
        screen.push_back(shown);
    };
    cfg.log = [&](const std::string& line) {
        std::lock_guard<std::mutex> lock(mu);
        logs.push_back(line);
    };
    Env env(std::move(cfg));
    const ScopeSet scopes{Scope::ReadSystem, Scope::PairRemotePlay};
    const auto a = env.bridge.add_device("Desk", ClientKind::Desktop, scopes), b = env.bridge.add_device("Other", ClientKind::Desktop, scopes);
    Recorder rec;  // outlives the clients
    Client c, other, plain;
    REQUIRE(c.connect(env.options(a)));
    REQUIRE(other.connect(env.options(b)));
    REQUIRE(plain.connect(env.options(env.desktop())));
    for (auto code : {await(plain.remoteplay().users()).code(), await(plain.remoteplay().register_begin()).code(),
                      await(plain.remoteplay().register_end()).code()})
        CHECK(code == ErrorCode::PermissionDenied);

    auto users = await(c.remoteplay().users());
    REQUIRE(users);
    REQUIRE(users->size() == 2u);
    CHECK((*users)[0].account_id == "AQIDBAUGBwg=" && !(*users)[0].no_account && (*users)[0].foreground);
    CHECK(!(*users)[1].account_id && (*users)[1].no_account && !(*users)[1].foreground);

    CHECK(await(c.remoteplay().register_end()).code() == ErrorCode::NotFound);  // nothing begun
    REQUIRE(await(other.subscribe({"*"}, rec.handler())));
    auto pin = await(c.remoteplay().register_begin());
    REQUIRE(pin);
    CHECK(proto::is_valid_remoteplay_pin(pin->pin) && pin->expires_in_s == 120u);
    // One PIN on the console: another device waits, and cannot end what is not its own.
    auto busy = await(other.remoteplay().register_begin());
    CHECK(busy.code() == ErrorCode::Conflict);
    const auto wait = busy.error().details.value("retry_after_ms", 0);
    CHECK(wait > 100'000 && wait <= 120'000);
    CHECK(await(other.remoteplay().register_end()).code() == ErrorCode::NotFound);
    auto second = await(c.remoteplay().register_begin());  // the same device replaces its own
    REQUIRE(second);
    CHECK(await(c.remoteplay().register_end()).value() == std::optional<bool>(false));
    CHECK(await(c.remoteplay().register_end()).code() == ErrorCode::NotFound);

    // The console's other answers, and a refusal with its code.
    env.bridge.set_remoteplay({{"users", json::array()}, {"registered", true}});
    CHECK(await(c.remoteplay().users())->empty());
    REQUIRE(await(c.remoteplay().register_begin()));
    CHECK(await(c.remoteplay().register_end()).value() == std::optional<bool>(true));
    auto over = await(c.remoteplay().register_begin());
    CHECK(over.code() == ErrorCode::RateLimited && over.error().details.value("retry_after_ms", 0) > 50'000);
    env.bridge.set_remoteplay({{"users", json::array()}, {"registered", nullptr}});
    REQUIRE(await(other.remoteplay().register_begin()));
    CHECK(!await(other.remoteplay().register_end()).value().has_value());
    env.bridge.set_remoteplay({{"users", json::array()}, {"refuses", "0x80FC0000"}});
    auto refused = await(other.remoteplay().register_begin());
    CHECK(refused.code() == ErrorCode::BackendError && refused.error().details.value("console_code", "") == "0x80FC0000");
    CHECK(await(other.remoteplay().register_end()).code() == ErrorCode::NotFound);  // no PIN was made

    // The PIN goes to its caller only.
    std::lock_guard<std::mutex> lock(mu);
    REQUIRE(screen.size() == 5u);
    CHECK_EQ(screen[0], "NOVA (Desk): Remote Play registration started");
    std::string seen;
    for (const auto& s : screen) seen += s + "\n";
    for (const auto& s : logs) seen += s + "\n";
    for (const auto& e : rec.snapshot()) seen += e.name + e.payload.dump() + "\n";
    for (const auto& secret : {pin->pin, second->pin, std::string("AQIDBAUGBwg=")}) CHECK(seen.find(secret) == std::string::npos);
}

TEST_CASE(remote_play_pin_ends_with_its_session_and_time) {
    auto cfg = Env::config();
    cfg.rate_limits = false;
    Env env(cfg);
    const ScopeSet scopes{Scope::ReadSystem, Scope::PairRemotePlay};
    const auto a = env.bridge.add_device("a", ClientKind::Desktop, scopes), b = env.bridge.add_device("b", ClientKind::Desktop, scopes);
    Client other;
    REQUIRE(other.connect(env.options(b)));
    auto free_again = [&] { return wait_until([&] { return await(other.remoteplay().register_begin()).ok(); }) && await(other.remoteplay().register_end()).ok(); };
    {
        Client c;
        REQUIRE(c.connect(env.options(a)));
        REQUIRE(await(c.remoteplay().register_begin()));
        CHECK(await(other.remoteplay().register_begin()).code() == ErrorCode::Conflict);
    }  // the session that began it closes
    CHECK(free_again());
    Client c;
    REQUIRE(c.connect(env.options(a)));
    REQUIRE(await(c.remoteplay().register_begin()));
    REQUIRE(await(c.devices().revoke(a.device_id)));
    CHECK(free_again());

    cfg.register_ttl = 50ms;
    Env brief(cfg);
    const auto d = brief.bridge.add_device("d", ClientKind::Desktop, scopes);
    Client e;
    REQUIRE(e.connect(brief.options(d)));
    REQUIRE(await(e.remoteplay().register_begin()));
    std::this_thread::sleep_for(80ms);
    CHECK(await(e.remoteplay().register_end()).code() == ErrorCode::NotFound);

    // Turned off on the console, as every console is until its config says otherwise; then a console without the function.
    for (bool supported : {false, true}) {
        Capability cap = *e.capability("remoteplay.register");
        cap.supported = supported;
        cap.available = false;
        brief.bridge.set_capability(cap);
        Client f;
        REQUIRE(f.connect(brief.options(d)));
        CHECK(await(f.remoteplay().register_begin()).code() == (supported ? ErrorCode::CapabilityUnavailable : ErrorCode::CapabilityUnsupported));
        CHECK(await(f.remoteplay().users()));
    }
}

// What a Bridge must not send is PROTOCOL_ERROR, and the error does not repeat it.
TEST_CASE(remote_play_from_other_bridges) {
    ScriptedBridge b;
    Client c;
    REQUIRE(c.connect(b.options()));
    auto success = [&](const char* method, json result) {
        std::lock_guard<std::mutex> lock(b.mu);
        b.answers[method] = {{"status", "success"}, {"result", std::move(result)}};
    };
    const json user = {{"user_id", 1}, {"name", "x"}, {"foreground", true}};
    success("remoteplay.users", {{"users", {user}}});  // the console did not say
    auto r = await(c.remoteplay().users());
    REQUIRE(r);
    CHECK(!(*r)[0].account_id && !(*r)[0].no_account);
    for (const json& id : {json("AAAAAAAAAAA="), json("secret-id"), json(7)}) {
        json bad = user;
        bad["account_id"] = id;
        success("remoteplay.users", {{"users", {bad}}});
        auto e = await(c.remoteplay().users());
        CHECK(e.code() == ErrorCode::ProtocolError && e.error().message.find("secret-id") == std::string::npos);
    }
    for (const json& bad : {json{{"pin", "1234567"}, {"expires_in_s", 60}}, json{{"pin", 12345678}, {"expires_in_s", 60}},
                            json{{"pin", "12345678"}}, json{{"pin", "12345678"}, {"expires_in_s", 0}}, json{{"pin", "12345678"}, {"expires_in_s", 301}}}) {
        success("remoteplay.register.begin", bad);
        auto e = await(c.remoteplay().register_begin());
        CHECK(e.code() == ErrorCode::ProtocolError && e.error().message.find("12345") == std::string::npos);
    }
    for (const json& bad : {json::object(), json{{"registered", "yes"}}}) {
        success("remoteplay.register.end", bad);
        CHECK(await(c.remoteplay().register_end()).code() == ErrorCode::ProtocolError);
    }
}

TEST_CASE(typed_domain_apis) {
    Env env;
    Client c;
    REQUIRE(c.connect(env.options(env.desktop(true))));
    auto status = await(c.system().get_status());
    REQUIRE(status);
    CHECK(status->connections >= 1u);
    auto caps = await(c.system().get_capabilities());
    REQUIRE(caps);
    CHECK(caps->size() == c.capabilities().size());
    CHECK(await(c.system().get_health())->status == "ok");
    auto active = await(c.games().get_active());
    REQUIRE(active);
    REQUIRE(active->has_value());
    CHECK((*active)->title_id == "TEST00001");
    auto page1 = await(c.games().get_library({std::nullopt, 3}));
    REQUIRE(page1);
    CHECK(page1->items.size() == 3u);
    REQUIRE(page1->next_cursor.has_value());
    auto page3 = await(c.games().get_library({std::string("6"), 3}));
    REQUIRE(page3);
    CHECK(page3->items.size() == 1u);
    CHECK(!page3->next_cursor.has_value());
    CHECK(await(c.games().get_library({std::nullopt, 500})).code() == ErrorCode::InvalidRequest);
    auto sessions = await(c.sessions().list());
    REQUIRE(sessions);
    CHECK(sessions->size() == 1u);
    auto me = await(c.sessions().get_active());
    REQUIRE(me);
    CHECK(me->client_kind == "desktop");
    auto plugins = await(c.plugins().list());
    REQUIRE(plugins);
    CHECK(plugins->size() == 3u);
    CHECK(await(c.plugins().get_info("sample.overlay"))->enabled);
    CHECK(await(c.plugins().get_info("nope")).code() == ErrorCode::NotFound);
    CHECK(await(c.plugins().get_health("sample.broken"))->status == "failing");
    auto metrics = await(c.telemetry().get_metrics());
    REQUIRE(metrics);
    bool saw_unavailable = false;
    for (const auto& m : *metrics) saw_unavailable = saw_unavailable || (m.quality == "unavailable" && !m.value);
    CHECK(saw_unavailable);
    CHECK(await(c.profiles().list())->size() == 3u);
    CHECK(await(c.profiles().apply("quiet")));
    CHECK(await(c.profiles().get("quiet"))->active);
    CHECK(await(c.profiles().reset()));
    CHECK(!await(c.profiles().get("quiet"))->active);
    CHECK(await(c.profiles().apply("missing")).code() == ErrorCode::NotFound);
    CHECK(await(c.diagnostics().get_health())->status == "degraded");
    auto logs = await(c.diagnostics().get_logs({}, std::string("warn")));
    REQUIRE(logs);
    CHECK(logs->items.size() == 2u);
    auto notes = await(c.notifications().list());
    REQUIRE(notes);
    CHECK(await(c.notifications().acknowledge(notes->front().id)));
    CHECK(await(c.notifications().list())->front().acknowledged);
    auto devices = await(c.devices().list());
    REQUIRE(devices);
    CHECK(devices->size() == 1u);
    CHECK(await(c.call("nosuch.method")).code() == ErrorCode::MethodNotFound);
    CHECK(await(c.call("Bad Method")).code() == ErrorCode::InvalidRequest);
}

TEST_CASE(deadlines) {
    Env env;
    env.bridge.set_method_delay("system.getStatus", 600ms);
    Client c;
    REQUIRE(c.connect(env.options(env.desktop())));
    CallOptions o;
    o.timeout = 100ms;
    auto start = std::chrono::steady_clock::now();
    auto r = await(c.call("system.getStatus", json::object(), o));
    auto took = std::chrono::steady_clock::now() - start;
    CHECK(r.code() == ErrorCode::DeadlineExceeded);
    CHECK(took < 500ms);
    // A request with a deadline longer than the delay succeeds.
    o.timeout = 2s;
    CHECK(await(c.call("system.getStatus", json::object(), o)));
    // The connection is still healthy (seq/mac stayed consistent).
    CHECK(await(c.system().get_info()));
}

TEST_CASE(events_subscribe_and_unsubscribe) {
    Env env;
    Recorder sys, all;  // declared before the client: handlers must outlive it
    Client c;
    REQUIRE(c.connect(env.options(env.desktop())));
    auto s1 = await(c.subscribe({"system.*"}, sys.handler()));
    REQUIRE(s1);
    auto s2 = await(c.subscribe({"*"}, all.handler()));
    REQUIRE(s2);
    CHECK(await(c.subscribe({"bad pattern"}, all.handler())).code() == ErrorCode::InvalidRequest);
    env.bridge.emit_event("system.warning", {{"message", "hot"}});
    env.bridge.emit_event("game.started", {{"title_id", "TEST00002"}});
    CHECK(wait_until([&] { return all.count("game.started") == 1 && sys.count("system.warning") == 1; }));
    CHECK(sys.count("game.started") == 0u);
    auto ev = sys.snapshot().front();
    CHECK(ev.payload["message"] == "hot");
    CHECK(!ev.event_id.empty());
    c.unsubscribe(*s1);
    c.unsubscribe(*s2);
    // events.unsubscribe went out; nothing else arrives.
    CHECK(await(c.system().get_info()));
    env.bridge.emit_event("system.warning", {{"message", "again"}});
    std::this_thread::sleep_for(100ms);
    CHECK(sys.count("system.warning") == 1u);
}

TEST_CASE(job_lifecycle_and_cancel) {
    Env env;
    Recorder rec;
    Client c;
    REQUIRE(c.connect(env.options(env.desktop(true))));
    REQUIRE(await(c.subscribe({"job.*"}, rec.handler())));
    CallOptions idem;
    idem.idempotency_key = "report-1";
    auto job = await(c.diagnostics().get_report(idem));
    REQUIRE(job);
    CHECK(job->state == JobState::Queued);
    auto again = await(c.diagnostics().get_report(idem));
    REQUIRE(again);
    CHECK(again->job_id == job->job_id);
    CHECK(wait_until([&] { return rec.count("job.completed") == 1; }));
    CHECK(rec.count("job.started") == 1u);
    CHECK(rec.count("job.progress") >= 1u);
    auto events = rec.snapshot();
    CHECK(events.back().correlation_id == std::optional<std::string>(job->job_id));
    auto done = events.back().job();
    REQUIRE(done.has_value());
    CHECK(done->progress == 1.0);
    auto got = await(c.jobs().get(job->job_id));
    REQUIRE(got);
    CHECK(got->state == JobState::Completed);
    CHECK(got->result.has_value());
    CHECK(await(c.jobs().cancel(job->job_id)).code() == ErrorCode::Conflict);
    CHECK(await(c.jobs().get("job-404")).code() == ErrorCode::NotFound);

    // Cancel a running job: the answer still says running, the end comes with job.cancelled (PROTOCOL.md 7).
    auto j2 = await(c.plugins().set_enabled("sample.logger", true));
    REQUIRE(j2);
    auto cancelled = await(c.jobs().cancel(j2->job_id));
    REQUIRE(cancelled);
    CHECK(cancelled->state == JobState::Running);
    CHECK(wait_until([&] { return rec.count("job.cancelled") == 1; }));
    std::this_thread::sleep_for(100ms);
    CHECK(await(c.jobs().get(j2->job_id))->state == JobState::Cancelled);
    CHECK(!await(c.plugins().get_info("sample.logger"))->enabled);

    // A job that fails.
    auto j3 = await(c.plugins().set_enabled("sample.broken", true));
    REQUIRE(j3);
    CHECK(wait_until([&] { return rec.count("job.failed") == 1; }));
    auto failed = await(c.jobs().get(j3->job_id));
    REQUIRE(failed);
    CHECK(failed->state == JobState::Failed);
    REQUIRE(failed->error.has_value());
    CHECK(failed->error->code == ErrorCode::BackendError);
    CHECK(await(c.jobs().list())->size() == 3u);
}

TEST_CASE(reconnect_restores_session_and_subscriptions) {
    Env env;
    std::mutex mu;
    std::vector<ConnectionState> states;
    Recorder rec;
    Client c;
    c.on_state_change([&](ConnectionState s) {
        std::lock_guard<std::mutex> lock(mu);
        states.push_back(s);
    });
    REQUIRE(c.connect(env.options(env.desktop())));
    REQUIRE(await(c.subscribe({"system.warning"}, rec.handler())));
    env.bridge.drop_connections();
    CHECK(wait_until([&] {
        std::lock_guard<std::mutex> lock(mu);
        return std::find(states.begin(), states.end(), ConnectionState::Reconnecting) != states.end();
    }));
    CHECK(wait_until([&] { return c.state() == ConnectionState::Authenticated; }));
    CHECK(await(c.system().get_status()));
    // Re-subscription happens asynchronously right after reconnect.
    CHECK(wait_until([&] {
        env.bridge.emit_event("system.warning", json::object());
        return rec.count("system.warning") >= 1;
    }));
}

TEST_CASE(reconnect_backoff_is_cancellable_and_bounded) {
    Env env;
    std::atomic<bool> refuse{false};
    auto opts = env.options(env.desktop());
    auto inner = opts.transport_factory;
    struct Refusing : ITransport {
        Result<void> connect(const Endpoint&, std::chrono::milliseconds) override {
            return make_error(ErrorCode::TransportError, "refused");
        }
        bool send(const std::string&) override { return false; }
        RecvStatus receive(std::string&, std::chrono::milliseconds) override { return RecvStatus::Closed; }
        void close() override {}
    };
    opts.transport_factory = [&, inner]() -> std::unique_ptr<ITransport> {
        if (refuse) return std::make_unique<Refusing>();
        return inner ? inner() : make_websocket_transport();
    };
    opts.reconnect.initial_delay = 50ms;
    opts.reconnect.max_delay = 2s;
    {
        Client c;
        REQUIRE(c.connect(opts));
        refuse = true;
        env.bridge.drop_connections();
        CHECK(wait_until([&] { return c.state() == ConnectionState::Reconnecting; }));
        // Pending work is failed, new requests fail fast while reconnecting.
        CHECK(await(c.system().get_info()).code() == ErrorCode::TransportError);
        std::this_thread::sleep_for(300ms);  // backoff has grown
        auto start = std::chrono::steady_clock::now();
        c.disconnect();
        CHECK(std::chrono::steady_clock::now() - start < 500ms);
        CHECK(c.state() == ConnectionState::Disconnected);
    }
    refuse = false;
    opts.reconnect.max_attempts = 2;
    opts.reconnect.max_delay = 50ms;
    Client c;
    REQUIRE(c.connect(opts));
    refuse = true;
    env.bridge.drop_connections();
    CHECK(wait_until([&] { return c.state() == ConnectionState::Disconnected; }));
    // connect() works again after giving up.
    refuse = false;
    CHECK(c.connect(opts));
}

TEST_CASE(revocation_closes_and_stops_reconnect) {
    Env env;
    auto victim_creds = env.tv();
    Client admin, victim;
    REQUIRE(admin.connect(env.options(env.desktop(true))));
    REQUIRE(victim.connect(env.options(victim_creds)));
    auto raw = raw_login(env, victim_creds);
    REQUIRE(raw);
    CHECK(await(admin.devices().revoke(victim_creds.device_id)));
    CHECK(wait_until([&] { return victim.state() == ConnectionState::Disconnected; }));
    // PROTOCOL.md 4.2: every connection of the device gets an id-null UNAUTHENTICATED, then the close.
    auto notice = receive_text(*raw);
    CHECK(notice.find("\"id\":null") != std::string::npos);
    CHECK(notice.find("UNAUTHENTICATED") != std::string::npos);
    CHECK(receive_text(*raw) == "<closed>");
    CHECK(await(admin.devices().revoke(victim_creds.device_id)).code() == ErrorCode::NotFound);
}

TEST_CASE(raw_mac_and_replay_rejection) {
    Env env;
    auto creds = env.desktop();
    for (int variant = 0; variant < 3; ++variant) {
        auto t = env.raw_transport();
        REQUIRE(t);
        auto hello = proto::decode_server_message(receive_text(*t));
        REQUIRE(hello);
        std::string server_nonce = std::get<proto::Event>(*hello.value).payload["server_nonce"];
        std::string cn = proto::generate_nonce();
        proto::Request login;
        login.id = "l";
        login.method = "auth.login";
        login.params = {{"device_id", creds.device_id}, {"client_nonce", cn},
                        {"proof", *proto::login_proof(creds.device_secret, server_nonce, cn)}};
        REQUIRE(t->send(proto::encode(login)));
        CHECK(receive_text(*t).find("\"status\":\"success\"") != std::string::npos);
        auto key = *proto::derive_session_key(creds.device_secret, server_nonce, cn);
        proto::Request r;
        r.id = "r1";
        r.method = "system.getStatus";
        std::string first = proto::sign_request(r, 1, key);
        REQUIRE(t->send(first));
        CHECK(receive_text(*t).find("\"status\":\"success\"") != std::string::npos);
        std::string bad;
        if (variant == 0) {
            bad = first;  // exact replay
        } else if (variant == 1) {
            bad = proto::sign_request(r, 2, key);
            bad[bad.find("\"mac\":\"") + 7] = bad[bad.find("\"mac\":\"") + 7] == 'a' ? 'b' : 'a';
        } else {
            r.id = "r2";
            bad = proto::encode(r);  // unsigned after login
        }
        REQUIRE(t->send(bad));
        CHECK(receive_text(*t).find("REPLAY_DETECTED") != std::string::npos);
        CHECK(receive_text(*t) == "<closed>");
    }
}

TEST_CASE(raw_invalid_messages_and_limits) {
    Env env;
    auto t = env.raw_transport();
    REQUIRE(t);
    receive_text(*t);  // hello
    REQUIRE(t->send("{not json"));
    auto resp = receive_text(*t);
    CHECK(resp.find("INVALID_REQUEST") != std::string::npos);
    CHECK(resp.find("\"id\":null") != std::string::npos);
    REQUIRE(t->send(R"({"protocol":"nova.bridge","version":"2.0","id":"v","method":"system.getInfo"})"));
    resp = receive_text(*t);
    CHECK(resp.find("UNSUPPORTED_VERSION") != std::string::npos);
    CHECK(resp.find("\"id\":\"v\"") != std::string::npos);
    std::string big = R"({"protocol":"nova.bridge","version":"1.0","id":"b","method":"system.getInfo","params":{"x":")" +
                      std::string(proto::kMaxMessageBytes, 'x') + "\"}}";
    t->send(big);
    resp = receive_text(*t);
    if (use_tcp()) CHECK(resp == "<closed>");  // WebSocket layer closes with 1009
    else CHECK(resp.find("PAYLOAD_TOO_LARGE") != std::string::npos);
}

TEST_CASE(session_expiry_raw) {
    // PROTOCOL.md 4.3: at expiry the server sends an id-null SESSION_EXPIRED, publishes session.ended and closes.
    auto cfg = Env::config();
    cfg.session_ttl = 300ms;
    Env env(cfg);
    Recorder ended;  // declared before the client: handlers must outlive it
    Client watcher;  // logs in later, so its session outlives the raw one
    auto creds = env.desktop();
    auto t = raw_login(env, creds);
    REQUIRE(t);
    REQUIRE(watcher.connect(env.options(env.desktop())));
    REQUIRE(await(watcher.subscribe({"session.ended"}, ended.handler())));
    auto resp = receive_text(*t);  // nothing sent: the server speaks first
    CHECK(resp.find("\"id\":null") != std::string::npos);
    CHECK(resp.find("SESSION_EXPIRED") != std::string::npos);
    CHECK(receive_text(*t) == "<closed>");
    CHECK(wait_until([&] {
        for (const auto& e : ended.snapshot())
            if (e.payload.value("device_id", "") == creds.device_id) return true;
        return false;
    }));
}

TEST_CASE(session_expiry_client_logs_in_again) {
    auto cfg = Env::config();
    cfg.session_ttl = 500ms;
    Env env(cfg);
    Client c;
    REQUIRE(c.connect(env.options(env.desktop())));
    auto first = await(c.sessions().get_active());
    REQUIRE(first);
    std::this_thread::sleep_for(600ms);
    // The client drops the expired connection, reconnects and logs in with its stored credentials.
    CHECK(wait_until([&] {
        auto now = await(c.sessions().get_active());
        return c.state() == ConnectionState::Authenticated && now && now->session_id != first->session_id;
    }));
}

TEST_CASE(rate_limit) {
    Env env;
    auto t = env.raw_transport();
    REQUIRE(t);
    receive_text(*t);
    proto::Request r;
    r.method = "system.getInfo";
    for (int i = 0; i < 60; ++i) {
        r.id = "q" + std::to_string(i);
        t->send(proto::encode(r));
    }
    int limited = 0;
    for (int i = 0; i < 60; ++i) limited += receive_text(*t).find("RATE_LIMITED") != std::string::npos;
    CHECK(limited >= 15);
}

TEST_CASE(in_flight_limit) {
    auto cfg = Env::config();
    cfg.rate_limits = false;  // isolate the in-flight limit from the rate limit
    Env env(cfg);
    env.bridge.set_method_delay("system.getInfo", 300ms);
    auto t = env.raw_transport();
    REQUIRE(t);
    receive_text(*t);
    proto::Request r;
    r.method = "system.getInfo";
    for (int i = 0; i < 70; ++i) {
        r.id = "f" + std::to_string(i);
        t->send(proto::encode(r));
    }
    int limited = 0, ok = 0;
    for (int i = 0; i < 70; ++i) {
        auto resp = receive_text(*t);
        limited += resp.find("RATE_LIMITED") != std::string::npos && resp.find("retry_after_ms") != std::string::npos;
        ok += resp.find("\"status\":\"success\"") != std::string::npos;
    }
    CHECK_EQ(limited, 6);
    CHECK_EQ(ok, 64);
}

// ---------------------------------------------------------------- ConsoleProvider (docs/PROVIDER.md)

namespace {
provider::NovaProviderOptions provider_options(Env& env, std::optional<DeviceCredentials> creds) {
    auto o = env.options(std::move(creds));
    provider::NovaProviderOptions p;
    p.endpoint = o.endpoint;
    p.credentials = o.credentials;
    p.transport_factory = o.transport_factory;
    p.timeout = 2s;
    return p;
}
}  // namespace

TEST_CASE(nova_provider_over_the_mock) {
    using provider::Capability;
    using provider::ErrorKind;
    using provider::Support;
    Env env;
    provider::NovaProvider p(provider_options(env, env.desktop()));
    CHECK_EQ(p.id(), "nova");
    CHECK(p.detect().value());
    auto version = p.version();
    CHECK(version.ok() && version.value() == "0.1.0-mock");

    auto caps = p.capabilities();
    REQUIRE(caps.ok());
    CHECK_EQ(caps->size(), 10u);
    for (auto c : provider::kAllCapabilities) {
        bool nova = c == Capability::Status || c == Capability::Events;
        CHECK(caps->at(c) == (nova ? Support::Supported : Support::Unsupported));
    }

    auto st = p.status();
    REQUIRE(st.ok());
    CHECK_EQ(st->provider_version, "0.1.0-mock");
    CHECK(st->firmware == std::optional<std::string>("0.00-mock"));
    CHECK(st->running_title_known && st->running_title && st->running_title->title_id == "TEST00001");
    CHECK(!st->uptime_ms && !st->free_space_bytes && !st->network);  // NOVA cannot tell: left empty

    std::mutex mu;
    std::vector<provider::ProviderEvent> seen;
    auto sub = p.subscribe({provider::EventKind::TitleChanged, provider::EventKind::Other}, [&](const provider::ProviderEvent& e) {
        std::lock_guard<std::mutex> lock(mu);
        seen.push_back(e);
    });
    REQUIRE(sub.ok());
    env.bridge.emit_event("game.started", {{"title_id", "TEST00002"}, {"name", "Sample Game Two"}});
    env.bridge.emit_event("system.warning", {{"message", "test"}});
    env.bridge.emit_event("game.exited", {{"title_id", "TEST00002"}});
    CHECK(wait_until([&] {
        std::lock_guard<std::mutex> lock(mu);
        return seen.size() >= 3;
    }));
    {
        std::lock_guard<std::mutex> lock(mu);
        REQUIRE(seen.size() >= 3);
        CHECK(seen[0].kind == provider::EventKind::TitleChanged && seen[0].title && seen[0].title->title_id == "TEST00002");
        CHECK(seen[1].kind == provider::EventKind::Other && seen[1].name == "system.warning");
        CHECK(seen[2].kind == provider::EventKind::TitleChanged && !seen[2].title);
    }
    CHECK(p.unsubscribe(*sub).ok());
    CHECK(p.subscribe({provider::EventKind::InstallProgress}, [](const provider::ProviderEvent&) {}).error().kind ==
          ErrorKind::NotSupported);

    // The eight capabilities NOVA v1 has no method for: NotSupported, nothing thrown.
    CHECK(p.read_klog(std::nullopt, 5).error().kind == ErrorKind::NotSupported);  // diagnostics.getLogs is not klog
    CHECK(p.install({"http://192.0.2.10:8080/pkg/demo.pkg", "", ""}).error().kind == ErrorKind::NotSupported);
    CHECK(p.uninstall("TEST00001").error().kind == ErrorKind::NotSupported);
    CHECK(p.install_queue().error().kind == ErrorKind::NotSupported);
    CHECK(p.cancel_install("t-1").error().kind == ErrorKind::NotSupported);
    CHECK(p.enter_rest_mode().error().kind == ErrorKind::NotSupported);
    CHECK(p.list_saves("").error().kind == ErrorKind::NotSupported);
    CHECK(p.list_files("/").error().kind == ErrorKind::NotSupported);
    CHECK(p.notify("hello").error().kind == ErrorKind::NotSupported);
}

TEST_CASE(nova_provider_untested_auth_and_unreachable) {
    using provider::ErrorKind;
    using provider::Support;
    Env env;
    auto creds = env.desktop();

    auto o = provider_options(env, creds);
    o.tested_versions = {"9.9.9"};  // the mock's version is not in it
    provider::NovaProvider untested(o);
    CHECK(untested.capabilities()->at(provider::Capability::Status) == Support::Untested);
    CHECK(untested.status().error().kind == ErrorKind::VersionUntested);
    o.allow_untested = true;
    CHECK(provider::NovaProvider(o).status().ok());

    provider::NovaProvider anonymous(provider_options(env, std::nullopt));
    CHECK(anonymous.detect().value());
    auto version = anonymous.version();
    CHECK(version.ok() && version.value() == "0.1.0-mock");
    CHECK(anonymous.capabilities().error().kind == ErrorKind::AuthRequired);
    CHECK(anonymous.status().error().kind == ErrorKind::AuthRequired);

    // The Bridge supports system.status, but a pairing without READ_SYSTEM may not use it.
    auto narrow = env.bridge.add_device("narrow", ClientKind::Tv, ScopeSet{Scope::ReadLibrary});
    provider::NovaProvider limited(provider_options(env, narrow));
    CHECK(limited.capabilities()->at(provider::Capability::Status) == Support::Supported);  // the Bridge can
    auto e = limited.status().error();                                                       // this pairing cannot
    CHECK(e.kind == ErrorKind::AuthRequired);
    CHECK_EQ(e.code, "PERMISSION_DENIED");

    provider::NovaProviderOptions nowhere;
    nowhere.endpoint.port = 1;  // nothing listens there
    nowhere.timeout = 500ms;
    nowhere.credentials = creds;
    provider::NovaProvider gone(nowhere);
    CHECK(!gone.detect().value());
    CHECK(gone.status().error().kind == ErrorKind::Unreachable);
}

TEST_CASE(nova_provider_detects_a_changed_provider) {
    using provider::ErrorKind;
    Env env;
    provider::NovaProvider p(provider_options(env, env.desktop()));
    REQUIRE(p.status().ok());  // first login: records provider.id "mock" and protocol major 1
    // Once the client has logged in again by itself, the next call checks the identity.
    auto after_reconnect = [&] {
        provider::Result<provider::ConsoleStatus> r = provider::ProviderError{ErrorKind::Unreachable, "", {}, true};
        wait_until([&] {
            r = p.status();
            return r.ok() || r.error().kind != ErrorKind::Unreachable;
        });
        return r;
    };

    env.bridge.drop_connections();  // same Bridge, same provider: still fine
    CHECK(after_reconnect().ok());

    env.bridge.set_provider({"other-provider", "Other provider", "1.0"});
    env.bridge.drop_connections();
    auto r = after_reconnect();
    REQUIRE(!r.ok());
    CHECK(r.error().kind == ErrorKind::ProviderChanged);
    CHECK(r.error().message.find("other-provider") != std::string::npos);
    // Sticky for this object; a new NovaProvider (re-detection) accepts the new provider.
    CHECK(p.status().error().kind == ErrorKind::ProviderChanged);
    CHECK(p.capabilities().error().kind == ErrorKind::ProviderChanged);
    CHECK(p.version().error().kind == ErrorKind::ProviderChanged);
    CHECK(provider::NovaProvider(provider_options(env, env.desktop())).status().ok());
}

TEST_CASE(nova_error_mapping) {
    using provider::ErrorKind;
    auto kind = [](ErrorCode c) { return provider::from_nova_error(make_error(c, "x")).kind; };
    CHECK(kind(ErrorCode::MethodNotFound) == ErrorKind::NotSupported);
    CHECK(kind(ErrorCode::CapabilityUnsupported) == ErrorKind::NotSupported);
    CHECK(kind(ErrorCode::Unauthenticated) == ErrorKind::AuthRequired);
    CHECK(kind(ErrorCode::PermissionDenied) == ErrorKind::AuthRequired);
    CHECK(kind(ErrorCode::SessionExpired) == ErrorKind::Unreachable);  // logs in again by itself; never re-pair
    CHECK(provider::from_nova_error(make_error(ErrorCode::SessionExpired, "x")).retryable);
    CHECK(kind(ErrorCode::TransportError) == ErrorKind::Unreachable);
    CHECK(kind(ErrorCode::Cancelled) == ErrorKind::Unreachable);
    CHECK(kind(ErrorCode::ProtocolError) == ErrorKind::ProviderChanged);
    CHECK(kind(ErrorCode::UnsupportedVersion) == ErrorKind::ProviderChanged);
    CHECK(kind(ErrorCode::ReplayDetected) == ErrorKind::ProviderChanged);
    for (auto c : {ErrorCode::InvalidRequest, ErrorCode::CapabilityUnavailable, ErrorCode::NotFound, ErrorCode::Conflict,
                   ErrorCode::RateLimited, ErrorCode::PayloadTooLarge, ErrorCode::DeadlineExceeded,
                   ErrorCode::BackendError, ErrorCode::Internal, ErrorCode::Unknown})
        CHECK(kind(c) == ErrorKind::Failed);
    auto f = provider::from_nova_error(make_error(ErrorCode::CapabilityUnavailable, "busy"));
    CHECK(f.retryable);
    CHECK_EQ(f.code, "CAPABILITY_UNAVAILABLE");
    CHECK_EQ(provider::to_string(provider::Capability::InstallQueue), "installQueue");
    CHECK(provider::capability_from_string("restMode") == provider::Capability::RestMode);
    CHECK(!provider::capability_from_string("power").has_value());
}

// Draft 1.2 console.notify (PROTOCOL.md 10.3): 3 per device and 6 per console in 60 s, whatever connects or pairs again.
TEST_CASE(console_notify_limits_and_private_text) {
    std::mutex mu;
    std::vector<std::string> screen;
    auto cfg = Env::config();
    cfg.on_notice = [&](const std::string& shown) {
        std::lock_guard<std::mutex> lock(mu);
        screen.push_back(shown);
    };
    Env env(std::move(cfg));
    auto device = [&](const char* name) { return env.bridge.add_device(name, ClientKind::Tv, ScopeSet{Scope::ReadSystem, Scope::NotifyConsole}); };
    auto notify = [&](const DeviceCredentials& creds, const std::string& text) {  // a new connection each time
        Client c;
        REQUIRE(c.connect(env.options(creds)));
        return await(c.call("console.notify", {{"text", text}}));
    };
    CHECK(notify(env.tv(), "hi").code() == ErrorCode::PermissionDenied);
    const auto a = device("a"), b = device("PC 192.0.2.10");  // b's name looks private: left out, not a refusal
    for (const char* text : {"from 192.0.2.10", "Code 123456", "/data/a.pkg", "\n"}) {
        auto r = notify(a, text);
        CHECK(r.code() == ErrorCode::InvalidRequest);
        CHECK(r.error().message.find(text) == std::string::npos);
    }
    for (int i = 0; i < 3; ++i) CHECK(notify(a, "100%s %n").ok());
    auto over = notify(a, "four");
    CHECK(over.code() == ErrorCode::RateLimited);
    const auto wait = over.error().details.value("retry_after_ms", 0);
    CHECK(wait > 50'000 && wait <= 60'000);
    for (int i = 0; i < 3; ++i) CHECK(notify(b, "ok").ok());
    CHECK(notify(device("a"), "seven").code() == ErrorCode::RateLimited);  // paired anew: the console's count stays
    std::lock_guard<std::mutex> lock(mu);
    REQUIRE(screen.size() == 6u);
    CHECK_EQ(screen[0], "NOVA (a): 100%s %n");
    CHECK_EQ(screen[5], "NOVA: ok");
}

// PROTOCOL.md 4.3: optional; what cannot be one is empty, never an error.
TEST_CASE(bridge_release_is_read_when_sent) {
    for (const std::string expected : {"", "0.1.0-dev.12"}) {
        auto cfg = Env::config();
        if (!expected.empty()) cfg.fixtures_dir = NOVA_RELEASE_FIXTURES_DIR;
        Env env(std::move(cfg));
        Client c;
        REQUIRE(c.connect(env.options()));
        REQUIRE(c.hello().has_value());
        const ServerHello hello = *c.hello();
        CHECK_EQ(hello.bridge_release, expected);
        CHECK_EQ(hello.bridge_version, "0.1.0-mock");
        auto reduced = await(c.system().get_info());
        REQUIRE(reduced);
        CHECK_EQ(reduced->bridge_release, expected);
        REQUIRE(await(c.login(env.tv())));
        auto full = await(c.system().get_info());
        REQUIRE(full);
        CHECK_EQ(full->bridge_release, expected);
    }
    json hello = {{"server_nonce", std::string(32, 'a')}, {"bridge_version", "0.1.0"}};
    json info = {{"bridge_version", "0.1.0"}, {"protocol_version", "1.0"}, {"platform", "ps4"}};
    for (const json& value : {json(7), json(nullptr), json::array({"0.1.0"}), json(std::string(33, '1')), json(std::string(100'000, 'x'))}) {
        hello["bridge_release"] = info["bridge_release"] = value;
        CHECK(detail::parse_hello(hello).bridge_release.empty());
        CHECK(detail::parse_system_info(info).bridge_release.empty());
        CHECK(detail::parse_hello(hello).bridge_version == "0.1.0");
    }
    hello["bridge_release"] = std::string(32, '1');
    CHECK(detail::parse_hello(hello).bridge_release == std::string(32, '1'));
}

NOVA_TEST_MAIN()
