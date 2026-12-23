// SPDX-License-Identifier: Apache-2.0
// The total limit of a request against hostile servers on loopback TCP: nothing the server sends,
// or does not read, stretches a limit or keeps close() waiting.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <functional>
#include <thread>

#include "nova/client.hpp"
#include "nova/protocol.hpp"
#include "nova/protocol/websocket.hpp"
#include "nova_test.hpp"
#include "socket_util.hpp"

using namespace nova;
using namespace std::chrono_literals;
namespace net = nova::detail;
namespace ws = nova::protocol::ws;
using nlohmann::json;
using Clock = std::chrono::steady_clock;

namespace {

constexpr auto kLimit = 300ms;
constexpr auto kInTime = 1800ms;  // kLimit and a margin for a busy machine, well under kGiveUp
constexpr auto kPrompt = 1000ms;  // close(), disconnect(), ~Client()
constexpr auto kGiveUp = 5s;      // the server ends the connection: a client that hangs fails instead of blocking

std::string frame(ws::Opcode op, const std::string& payload, bool fin = true) { return ws::encode_frame(op, payload, fin); }

std::string repeat(const std::string& s, int n) {
    std::string out;
    while (n-- > 0) out += s;
    return out;
}

std::string event(const std::string& name, std::uint64_t n, json payload) {
    return json{{"protocol", "nova.bridge"}, {"version", "1.0"}, {"type", "event"}, {"event", name},
                {"event_id", "e-" + std::to_string(n)}, {"schema", "1.0"}, {"ts", "2026-12-12T00:00:00.000Z"},
                {"seq", n}, {"source", "nova"}, {"payload", std::move(payload)}}
        .dump();
}

struct Conn {
    int fd;
    int number;  // 1 for the first connection
    const std::atomic<bool>& stop;
    Clock::time_point end = Clock::now() + kGiveUp;
    std::string head{};  // the client's upgrade request
    std::size_t head_size = 0;
    ws::Decoder decoder{ws::Role::Server};

    bool alive() const { return !stop && Clock::now() < end; }
    bool send(const std::string& bytes) {
        for (std::size_t at = 0; at < bytes.size();) {
            if (!alive()) return false;
            long n = net::send_some(fd, bytes.data() + at, bytes.size() - at);
            if (n == net::kWouldBlock) std::this_thread::sleep_for(1ms);
            else if (n < 0) return false;
            else at += std::size_t(n);
        }
        return true;
    }
    // Reads what is there; false when the client is gone.
    bool read(std::string& out, int wait_ms) {
        char buf[16384];
        auto w = net::wait_readable(fd, wait_ms);
        if (w == net::WaitResult::Timeout) return true;
        long n = w == net::WaitResult::Ready ? net::recv_some(fd, buf, sizeof buf) : -1;
        if (n > 0) out.append(buf, std::size_t(n));
        return n > 0 || n == net::kWouldBlock;
    }
    bool drain() {
        std::string ignored;
        return read(ignored, 0);
    }
    void idle() {  // open, silent and not reading
        while (alive()) std::this_thread::sleep_for(5ms);
    }
    // The next message of the client, or an empty payload when it is gone.
    ws::Message next() {
        ws::Message m;
        for (;;) {
            auto st = decoder.next(m);
            if (st == ws::Decoder::Status::Message) return m;
            std::string in;
            if (st == ws::Decoder::Status::Error || !alive() || !read(in, 20)) return {};
            decoder.feed(in);
        }
    }
    bool read_request(ws::UpgradeRequest& req) {
        std::string err;
        while (alive()) {
            if (ws::parse_upgrade_request(head, req, head_size, err) == ws::ParseStatus::Ok) return true;
            if (!read(head, 20)) return false;
        }
        return false;
    }
    bool upgrade(bool hello = true) {
        ws::UpgradeRequest req;
        if (!read_request(req) || !send(ws::make_upgrade_response(req.key))) return false;
        return !hello || send(frame(ws::Opcode::Text, event("hello", 1,
                                                            {{"server_nonce", std::string(32, 'a')}, {"bridge_version", "0"},
                                                             {"protocol_versions", {"1.0"}}, {"provider", "x"}})));
    }
};

// Serves one connection at a time with `script`.
struct Server {
    std::uint16_t port = 0;
    std::atomic<int> accepted{0};
    std::atomic<bool> stop{false};
    int listen_fd;
    std::thread thread;

    explicit Server(std::function<void(Conn&)> script) {
        std::string err;
        listen_fd = net::tcp_listen("127.0.0.1", 0, port, err);
        if (listen_fd < 0) throw std::runtime_error("listen failed: " + err);
        thread = std::thread([this, script = std::move(script)] {
            while (!stop) {
                std::string remote;
                if (net::wait_readable(listen_fd, 20) != net::WaitResult::Ready) continue;
                int fd = net::tcp_accept(listen_fd, remote);
                if (fd < 0) continue;
                net::make_nonblocking(fd);
                Conn c{fd, ++accepted, stop};
                script(c);
                net::shutdown_socket(fd);
                net::close_socket(fd);
            }
        });
    }
    ~Server() {
        stop = true;
        thread.join();
        net::close_socket(listen_fd);
    }
    Endpoint endpoint() const {
        Endpoint ep;
        ep.port = port;
        return ep;
    }
    ConnectionOptions options(std::chrono::milliseconds connect_timeout = 3s) const {
        ConnectionOptions o;
        o.endpoint = endpoint();
        o.connect_timeout = connect_timeout;
        o.request_timeout = kLimit;
        o.reconnect.enabled = false;
        return o;
    }
};

template <typename F>
std::chrono::milliseconds timed(F&& f) {
    auto start = Clock::now();
    f();
    return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start);
}

// `flood` runs for ever on an open connection: a request, a connect() still waiting for the hello and a
// receive() all end at their limit, and closing is prompt, also while another thread receives.
void check_flood(const std::function<void(Conn&)>& flood, bool messages = false) {
    {
        Server s([&](Conn& c) { if (c.upgrade()) flood(c); });
        Client c;
        REQUIRE(c.connect(s.options()));
        ErrorCode code{};
        auto took = timed([&] { code = c.call("system.getInfo").get().code(); });
        CHECK_EQ(code, ErrorCode::DeadlineExceeded);
        CHECK(took >= kLimit - 20ms);
        CHECK(took < kInTime);
        CHECK(timed([&] { c.disconnect(); }) < kPrompt);
    }
    {
        Server s([&](Conn& c) { if (c.upgrade(false)) flood(c); });
        Client c;
        ErrorCode code{};
        CHECK(timed([&] { code = c.connect(s.options(kLimit)).code(); }) < kInTime);
        CHECK_EQ(code, ErrorCode::DeadlineExceeded);
    }
    Server s([&](Conn& c) { if (c.upgrade(false)) flood(c); });
    auto t = make_websocket_transport();
    REQUIRE(t->connect(s.endpoint(), 3s));
    std::string out;
    if (!messages) {
        auto st = ITransport::RecvStatus::Message;
        CHECK(timed([&] { st = t->receive(out, kLimit); }) < kInTime);
        CHECK_EQ(st, ITransport::RecvStatus::Timeout);
    }
    std::thread reader([&] {
        while (t->receive(out, 30s) == ITransport::RecvStatus::Message) {}
    });
    std::this_thread::sleep_for(200ms);
    CHECK(timed([&] {
              t->close();
              reader.join();
          }) < kPrompt);
}

// Header bytes that never end, one at a time.
void drip_handshake(Conn& c) {
    ws::UpgradeRequest req;
    if (!c.read_request(req) || !c.send("HTTP/1.1 101 Switching Protocols\r\nX-Slow: ")) return;
    while (c.send("x")) std::this_thread::sleep_for(2ms);
}

}  // namespace

TEST_CASE(pings_without_end) {
    const std::string pings = repeat(frame(ws::Opcode::Ping, "p"), 64);
    check_flood([&](Conn& c) { while (c.send(pings) && c.drain()) {} });
}

TEST_CASE(pings_without_end_and_the_pongs_are_never_read) {
    const std::string pings = repeat(frame(ws::Opcode::Ping, std::string(125, 'p')), 64);
    check_flood([&](Conn& c) { while (c.send(pings)) {} });
}

TEST_CASE(message_that_never_ends) {
    const std::string empty = repeat(frame(ws::Opcode::Continuation, "", false), 8192);
    check_flood([&](Conn& c) {
        c.send(frame(ws::Opcode::Text, "{", false));
        while (c.send(empty)) {}
    });
}

TEST_CASE(events_without_end) {
    check_flood([](Conn& c) {
        for (std::uint64_t n = 2; c.send(frame(ws::Opcode::Text, event("system.warning", n, json::object()))); ++n) {}
    }, true);
}

TEST_CASE(requests_nobody_reads) {
    const json big = {{"text", std::string(250000, 'x')}};
    // Each call and send is timed on its own: encoding them all takes seconds under a sanitizer.
    auto script = [](Conn& c) {
        c.end += 20s;
        if (c.upgrade()) c.idle();
    };
    {
        Server s(script);
        Client c;
        REQUIRE(c.connect(s.options()));
        std::vector<Future<json>> answers;
        auto slowest = 0ms;
        auto last = Clock::now();
        for (int i = 0; i < 32; ++i) {  // 8 MB, more than the sockets take
            last = Clock::now();
            slowest = std::max(slowest, timed([&] { answers.push_back(c.call("console.notify", big)); }));
        }
        CHECK(slowest < kPrompt);
        for (auto& a : answers) CHECK_EQ(a.get().code(), ErrorCode::DeadlineExceeded);
        CHECK(Clock::now() - last < kInTime);
        CHECK(timed([&] { c.disconnect(); }) < kPrompt);
    }
    // What waits for a peer that does not read is bounded: send() refuses, it neither blocks nor grows for ever.
    Server s(script);
    auto t = make_websocket_transport();
    REQUIRE(t->connect(s.endpoint(), 3s));
    const std::string text = big.dump();
    int sent = 0;
    auto slowest = 0ms;
    for (bool ok = true; ok && sent < 200; sent += ok) slowest = std::max(slowest, timed([&] { ok = t->send(text); }));
    CHECK(slowest < kPrompt);
    CHECK(sent < 200);
    CHECK(timed([&] { t->close(); }) < kPrompt);
}

TEST_CASE(dripped_handshake) {
    Server s(drip_handshake);
    {
        Client c;
        ErrorCode code{};
        CHECK(timed([&] { code = c.connect(s.options(kLimit)).code(); }) < kInTime);
        CHECK_EQ(code, ErrorCode::TransportError);
    }
    // close() from another thread ends a connect().
    auto t = make_websocket_transport();
    bool connected = true;
    std::thread connecting([&] { connected = t->connect(s.endpoint(), 30s).ok(); });
    while (s.accepted < 2) std::this_thread::sleep_for(5ms);
    CHECK(timed([&] {
              t->close();
              connecting.join();
          }) < kPrompt);
    CHECK(!connected);
}

TEST_CASE(disconnect_during_a_reconnect) {
    // The first connection drops after its hello, the reconnect meets a handshake that never ends.
    Server s([](Conn& c) {
        if (c.number > 1) drip_handshake(c);
        else c.upgrade();
    });
    auto c = std::make_unique<Client>();
    auto o = s.options(30s);
    o.reconnect.enabled = true;
    o.reconnect.initial_delay = 10ms;
    REQUIRE(c->connect(o));
    while (s.accepted < 2) std::this_thread::sleep_for(5ms);
    std::this_thread::sleep_for(50ms);
    CHECK(timed([&] { c.reset(); }) < kPrompt);
}

#if defined(__linux__)  // a full accept queue leaves a connect waiting; elsewhere it is refused
TEST_CASE(close_ends_a_tcp_connect) {
    std::string err;
    std::uint16_t port = 0;
    int listener = net::tcp_listen("127.0.0.1", 0, port, err);
    REQUIRE(listener >= 0);
    std::vector<int> filling;
    for (int fd = 0; fd >= 0 && filling.size() < 100;)
        if ((fd = net::tcp_connect("127.0.0.1", port, 200, err)) >= 0) filling.push_back(fd);
    auto t = make_websocket_transport();
    Endpoint ep;
    ep.port = port;
    CHECK(timed([&] { CHECK(!t->connect(ep, kLimit)); }) < kInTime);
    t = make_websocket_transport();
    std::thread connecting([&] { CHECK(!t->connect(ep, 30s)); });
    std::this_thread::sleep_for(100ms);
    CHECK(timed([&] {
              t->close();
              connecting.join();
          }) < kPrompt);
    for (int fd : filling) net::close_socket(fd);
    net::close_socket(listener);
}
#endif

TEST_CASE(honest_slow_answer_and_its_pings) {
    std::atomic<int> pongs{0};
    Server s([&](Conn& c) {
        if (!c.upgrade()) return;
        c.decoder.feed(c.head.substr(c.head_size));
        std::string id = json::parse(c.next().payload)["id"];
        for (int i = 0; i < 4; ++i) {
            std::string payload = "ping " + std::to_string(i);
            c.send(frame(ws::Opcode::Ping, payload));
            auto m = c.next();
            if (m.opcode == ws::Opcode::Pong && m.payload == payload) ++pongs;
            std::this_thread::sleep_for(100ms);
        }
        c.send(frame(ws::Opcode::Text, json{{"protocol", "nova.bridge"}, {"version", "1.0"}, {"id", id},
                                            {"status", "success"}, {"result", {{"slow", true}}}}
                                           .dump()));
        c.idle();
    });
    Client c;
    auto o = s.options();
    o.request_timeout = 4s;
    REQUIRE(c.connect(o));
    auto r = c.call("system.getInfo").get();
    REQUIRE(r);
    CHECK((*r)["slow"] == true);
    CHECK_EQ(pongs.load(), 4);
}

TEST_CASE(large_requests_to_a_slow_reader) {
    // More than the socket takes at once: what is left over is sent, whole and in order, once the server reads.
    Server s([](Conn& c) {
        if (!c.upgrade()) return;
        c.end += 20s;
        std::this_thread::sleep_for(300ms);
        c.decoder.feed(c.head.substr(c.head_size));
        for (int i = 0; i < 40; ++i) {
            auto req = json::parse(c.next().payload, nullptr, false);
            if (!req.is_object()) return;
            c.send(frame(ws::Opcode::Text, json{{"protocol", "nova.bridge"}, {"version", "1.0"}, {"id", req["id"]},
                                                {"status", "success"},
                                                {"result", {{"size", req["params"]["text"].get<std::string>().size()}}}}
                                               .dump()));
        }
        c.idle();
    });
    Client c;
    auto o = s.options();
    o.request_timeout = 20s;
    REQUIRE(c.connect(o));
    std::vector<Future<json>> answers;
    for (int i = 0; i < 40; ++i) answers.push_back(c.call("console.notify", {{"text", std::string(250000 + i, 'x')}}));
    for (int i = 0; i < 40; ++i) {
        auto r = answers[i].get();
        REQUIRE(r);
        CHECK_EQ((*r)["size"].get<int>(), 250000 + i);
    }
}

TEST_CASE(close_during_an_inprocess_connect) {
    struct ClosingServer final : InProcessServer {
        ITransport* transport = nullptr;
        int closed = 0;
        std::optional<std::uint64_t> on_open(Peer) override {
            transport->close();
            return 7;
        }
        void on_message(std::uint64_t, const std::string&) override {}
        void on_close(std::uint64_t id) override { closed += id == 7; }
    } server;
    {
        auto t = make_inprocess_transport(server);
        server.transport = t.get();
        CHECK(!t->connect({}, kLimit));
    }
    CHECK_EQ(server.closed, 1);
}

TEST_CASE(disconnect_as_a_connect_ends) {
    // Another thread disconnects while the transport hands over the hello it already had: connect() must not
    // report a connection that nothing serves, where a request would never end.
    struct LastHello final : ITransport {
        Client& client;
        explicit LastHello(Client& c) : client(c) {}
        Result<void> connect(const Endpoint&, std::chrono::milliseconds) override { return {}; }
        bool send(const std::string&) override { return true; }
        RecvStatus receive(std::string& out, std::chrono::milliseconds) override {
            std::thread([this] { client.disconnect(); }).join();
            out = event("hello", 1, {{"server_nonce", std::string(32, 'a')}, {"bridge_version", "0"},
                                     {"protocol_versions", {"1.0"}}, {"provider", "x"}});
            return RecvStatus::Message;
        }
        void close() override {}
    };
    Client c;
    ConnectionOptions o;
    o.request_timeout = kLimit;
    o.transport_factory = [&] { return std::make_unique<LastHello>(c); };
    CHECK_EQ(c.connect(o).code(), ErrorCode::TransportError);
    CHECK_EQ(c.state(), ConnectionState::Disconnected);
    CHECK(c.call("system.getInfo").wait_for(kInTime) == std::future_status::ready);
}

TEST_CASE(retry_after_is_bounded) {
    for (auto [header, ms] : {std::pair<const char*, long>{"99999999999999999999", 300000}, {"9223372036854775", 300000},
                              {"7", 7000}, {"-3", 1000}, {"soon", 1000}}) {
        Server s([header = header](Conn& c) {
            ws::UpgradeRequest req;
            if (!c.read_request(req)) return;
            c.send(std::string("HTTP/1.1 503 Service Unavailable\r\nRetry-After: ") + header + "\r\n\r\n");
            c.drain();
        });
        auto r = make_websocket_transport()->connect(s.endpoint(), 3s);
        REQUIRE(!r);
        CHECK_EQ(r.error().details.value("retry_after_ms", 0LL), (long long)ms);
    }
}

NOVA_TEST_MAIN()
