// SPDX-License-Identifier: Apache-2.0
// Client core: connection lifecycle, request/response matching, signing,
// deadlines, events and reconnect.
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <random>
#include <thread>
#include <unordered_map>
#include <unordered_set>

#include "nova/client.hpp"
#include "nova/protocol.hpp"
#include "parse.hpp"

namespace nova {

namespace proto = protocol;
using nlohmann::json;
using Clock = std::chrono::steady_clock;

const char* to_string(ConnectionState s) {
    switch (s) {
        case ConnectionState::Disconnected: return "disconnected";
        case ConnectionState::Connecting: return "connecting";
        case ConnectionState::Connected: return "connected";
        case ConnectionState::Authenticated: return "authenticated";
        case ConnectionState::Reconnecting: return "reconnecting";
    }
    return "unknown";
}

namespace {

constexpr auto kPollInterval = std::chrono::milliseconds(25);
constexpr std::size_t kDedupWindow = 512;

struct Established {
    std::shared_ptr<ITransport> transport;
    ServerHello hello;
    std::optional<proto::Digest256> session_key;
    std::optional<LoginInfo> login;
};

// Receives until a message satisfying `pick` arrives (other messages are dropped).
template <typename Pick>
Result<proto::ServerMessage> receive_until(ITransport& t, Clock::time_point deadline, Pick pick) {
    for (;;) {
        auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now());
        if (left.count() <= 0) return make_error(ErrorCode::DeadlineExceeded, "timed out waiting for the Bridge");
        std::string text;
        auto st = t.receive(text, left);
        if (st == ITransport::RecvStatus::Closed)
            return make_error(ErrorCode::TransportError, "connection closed by the Bridge");
        if (st == ITransport::RecvStatus::Timeout) continue;
        auto msg = proto::decode_server_message(text);
        if (msg && pick(*msg.value)) return std::move(*msg.value);
    }
}

// PROTOCOL.md 4.5: without secure randomness there is no nonce, and nothing is sent (fail closed).
std::optional<std::string> fresh_nonce() {
    try {
        return proto::generate_nonce();
    } catch (const std::exception&) {
        return std::nullopt;
    }
}
const char* const kNoRandom = "secure random source failed; nothing was sent";

// `opened` gets the transport before it connects, so another thread can close it.
Result<Established> establish(const ConnectionOptions& opts, const std::optional<DeviceCredentials>& creds,
                              const std::function<void(std::shared_ptr<ITransport>)>& opened) {
    Established e;
    e.transport = opts.transport_factory ? std::shared_ptr<ITransport>(opts.transport_factory())
                                         : std::shared_ptr<ITransport>(make_websocket_transport());
    if (!e.transport) return make_error(ErrorCode::TransportError, "transport factory returned null");
    opened(e.transport);
    auto deadline = Clock::now() + opts.connect_timeout;
    auto c = e.transport->connect(opts.endpoint, opts.connect_timeout);
    if (!c) return c.error();
    auto fail = [&](Error err) -> Result<Established> {
        e.transport->close();
        return err;
    };

    auto hello = receive_until(*e.transport, deadline, [](const proto::ServerMessage& m) {
        auto* ev = std::get_if<proto::Event>(&m);
        return ev && ev->event == "hello";
    });
    if (!hello) return fail(hello.error());
    try {
        e.hello = detail::parse_hello(std::get<proto::Event>(*hello).payload);
    } catch (const std::exception&) {
        return fail(make_error(ErrorCode::ProtocolError, "malformed hello event"));
    }
    if (!proto::is_lower_hex(e.hello.server_nonce, 32))
        return fail(make_error(ErrorCode::ProtocolError, "hello.server_nonce must be 32 hex chars"));

    if (!creds) return e;
    auto nonce = fresh_nonce();
    if (!nonce) return fail(make_error(ErrorCode::Internal, kNoRandom));
    const std::string& client_nonce = *nonce;
    auto proof = proto::login_proof(creds->device_secret, e.hello.server_nonce, client_nonce);
    if (!proof) return fail(make_error(ErrorCode::InvalidRequest, "device_secret must be 64 hex chars"));
    proto::Request req;
    req.id = "login-0";
    req.method = "auth.login";
    req.params = {{"device_id", creds->device_id}, {"client_nonce", client_nonce}, {"proof", *proof}};
    req.deadline_ms = std::uint32_t(std::max<long long>(1, opts.connect_timeout.count()));
    if (!e.transport->send(proto::encode(req))) return fail(make_error(ErrorCode::TransportError, "send failed"));
    auto resp = receive_until(*e.transport, deadline, [](const proto::ServerMessage& m) {
        auto* r = std::get_if<proto::Response>(&m);
        return r && r->id && *r->id == "login-0";
    });
    if (!resp) return fail(resp.error());
    auto& r = std::get<proto::Response>(*resp);
    if (!r.ok) return fail(r.error);
    try {
        e.login = detail::parse_login(r.result);
    } catch (const std::exception&) {
        return fail(make_error(ErrorCode::ProtocolError, "malformed auth.login result"));
    }
    e.session_key = proto::derive_session_key(creds->device_secret, e.hello.server_nonce, client_nonce);
    return e;
}

}  // namespace

struct Client::Impl {
    struct Pending {
        Completion done;
        Clock::time_point deadline;
    };
    struct Sub {
        SubscriptionId id;
        std::vector<std::string> patterns;
        EventHandler handler;
    };

    // ---- guarded by mu
    mutable std::mutex mu;
    std::condition_variable cv;
    ConnectionOptions opts;
    ConnectionState state = ConnectionState::Disconnected;
    bool stopping = false;
    bool revoked = false;  // the server said this device was revoked: do not reconnect
    std::thread io;
    std::shared_ptr<ITransport> connecting;  // while establish() runs: disconnect() closes it
    StateHandler state_handler;
    std::optional<ServerHello> hello;
    ScopeSet granted;
    std::vector<Capability> caps;
    std::optional<DeviceCredentials> creds;
    std::unordered_map<std::string, Pending> pending;
    std::uint64_t next_id = 1;
    std::vector<Sub> subs;
    SubscriptionId next_sub = 1;
    std::deque<std::string> recent_ids;
    std::unordered_set<std::string> recent_set;
    std::mt19937 rng{std::random_device{}()};

    // ---- guarded by send_mu (serializes seq assignment and sending)
    std::mutex send_mu;
    std::shared_ptr<ITransport> transport;
    std::optional<proto::Digest256> session_key;
    std::uint64_t next_seq = 1;
    // PROTOCOL.md §4.3: nothing is sent between auth.login and its answer; calls made meanwhile wait here.
    bool login_pending = false;
    std::vector<proto::Request> held;

    void set_state(ConnectionState s) {
        StateHandler h;
        {
            std::lock_guard<std::mutex> lock(mu);
            if (state == s) return;
            state = s;
            h = state_handler;
        }
        if (h) h(s);
    }

    void install(Established& e) {
        {
            std::lock_guard<std::mutex> lock(send_mu);
            transport = e.transport;
            session_key = e.session_key;
            next_seq = 1;
            login_pending = false;
            held.clear();
        }
        {
            std::lock_guard<std::mutex> lock(mu);
            hello = e.hello;
            if (e.login) {
                granted = e.login->granted_scopes;
                caps = e.login->capabilities;
            } else {
                granted = ScopeSet();
                caps.clear();
            }
        }
        set_state(e.login ? ConnectionState::Authenticated : ConnectionState::Connected);
    }

    std::vector<std::pair<Completion, Error>> take_all_pending(const Error& err) {
        std::vector<std::pair<Completion, Error>> out;
        for (auto& [id, p] : pending) out.emplace_back(std::move(p.done), err);
        pending.clear();
        return out;
    }

    static void run(std::vector<std::pair<Completion, Error>>& v) {
        for (auto& [done, err] : v) done(err);
    }

    void connection_lost(const std::shared_ptr<ITransport>& t) {
        {
            std::lock_guard<std::mutex> lock(send_mu);
            if (transport == t) {
                transport.reset();
                session_key.reset();
                login_pending = false;
                held.clear();
            }
        }
        t->close();
        std::vector<std::pair<Completion, Error>> failed;
        bool reconnect;
        {
            std::lock_guard<std::mutex> lock(mu);
            failed = take_all_pending(make_error(ErrorCode::TransportError, "connection lost"));
            reconnect = !stopping && opts.reconnect.enabled && !revoked;
        }
        run(failed);
        set_state(reconnect ? ConnectionState::Reconnecting : ConnectionState::Disconnected);
    }

    std::chrono::milliseconds backoff(int attempt) {
        const auto& p = opts.reconnect;
        double d = double(p.initial_delay.count());
        for (int i = 0; i < attempt && d < double(p.max_delay.count()); ++i) d *= p.multiplier;
        d = std::min(d, double(p.max_delay.count()));
        std::uniform_real_distribution<double> dist(1.0 - std::clamp(p.jitter, 0.0, 1.0), 1.0);
        std::lock_guard<std::mutex> lock(mu);
        return std::chrono::milliseconds((long long)(d * dist(rng)));
    }

    Result<Established> open(const ConnectionOptions& o, const std::optional<DeviceCredentials>& c) {
        auto r = establish(o, c, [this](std::shared_ptr<ITransport> t) {
            std::lock_guard<std::mutex> lock(mu);
            if (stopping) t->close();
            connecting = std::move(t);
        });
        std::shared_ptr<ITransport> done;  // released outside the lock
        std::lock_guard<std::mutex> lock(mu);
        done.swap(connecting);
        return r;
    }

    // Returns false when the I/O thread should exit.
    bool reconnect() {
        {
            std::lock_guard<std::mutex> lock(mu);
            if (!opts.reconnect.enabled || revoked) return false;  // a revoked device never reconnects (§4.2)
        }
        std::chrono::milliseconds server_wait{0};  // Retry-After of a full server (PROTOCOL.md §1)
        for (int attempt = 0;; ++attempt) {
            std::optional<DeviceCredentials> c;
            {
                std::unique_lock<std::mutex> lock(mu);
                if (opts.reconnect.max_attempts > 0 && attempt >= opts.reconnect.max_attempts) {
                    lock.unlock();
                    set_state(ConnectionState::Disconnected);
                    return false;
                }
                lock.unlock();
                auto delay = std::max(backoff(attempt), server_wait);
                lock.lock();
                if (cv.wait_for(lock, delay, [&] { return stopping; })) return false;
                c = creds;
            }
            auto e = open(opts, c);
            {
                std::lock_guard<std::mutex> lock(mu);
                if (stopping) {
                    if (e) e->transport->close();
                    return false;
                }
            }
            if (e) {
                install(*e);
                resubscribe();
                return true;
            }
            // Untrusted input (PROTOCOL.md L2): only an integer counts, clamped to 0..300000 ms.
            const auto ra = e.error().details.find("retry_after_ms");
            server_wait = std::chrono::milliseconds(ra != e.error().details.end() && ra->is_number_integer()
                                                        ? std::clamp<long long>(ra->get<long long>(), 0, 300000)
                                                        : 0);
            // Revoked or unknown device: retrying cannot succeed.
            if (e.code() == ErrorCode::Unauthenticated) {
                set_state(ConnectionState::Disconnected);
                return false;
            }
        }
    }

    void resubscribe() {
        std::vector<std::string> all;
        {
            std::lock_guard<std::mutex> lock(mu);
            for (const auto& s : subs)
                for (const auto& p : s.patterns)
                    if (std::find(all.begin(), all.end(), p) == all.end()) all.push_back(p);
        }
        if (!all.empty()) send("events.subscribe", json{{"events", all}}, {}, false, [](Result<json>) {});
    }

    // Returns true when the session has expired (the caller then reconnects and logs in again).
    bool handle(const std::string& text) {
        auto msg = proto::decode_server_message(text);
        if (!msg) return false;  // shortcut: malformed server messages are dropped silently, no logging hook yet
        if (auto* r = std::get_if<proto::Response>(&*msg.value)) {
            bool expired = !r->ok && r->error.code == ErrorCode::SessionExpired;
            // PROTOCOL.md §4.2: an unsolicited UNAUTHENTICATED (id null) means this device was revoked.
            if (!r->id && !r->ok && r->error.code == ErrorCode::Unauthenticated) {
                std::lock_guard<std::mutex> lock(mu);
                revoked = true;
                return true;
            }
            if (!r->id) return expired;
            Completion done;
            {
                std::lock_guard<std::mutex> lock(mu);
                auto it = pending.find(*r->id);
                if (it == pending.end()) return expired;  // late response after a local deadline
                done = std::move(it->second.done);
                pending.erase(it);
            }
            if (r->ok) done(std::move(r->result));
            else done(std::move(r->error));
            return expired;
        }
        auto& ev = std::get<proto::Event>(*msg.value);
        if (ev.event == "hello") return false;
        std::vector<EventHandler> handlers;
        {
            std::lock_guard<std::mutex> lock(mu);
            if (recent_set.count(ev.event_id)) return false;
            recent_set.insert(ev.event_id);
            recent_ids.push_back(ev.event_id);
            if (recent_ids.size() > kDedupWindow) {
                recent_set.erase(recent_ids.front());
                recent_ids.pop_front();
            }
            for (const auto& s : subs)
                for (const auto& p : s.patterns)
                    if (proto::event_pattern_matches(p, ev.event)) {
                        handlers.push_back(s.handler);
                        break;
                    }
        }
        if (handlers.empty()) return false;
        EventMessage em{ev.event, ev.event_id, ev.ts, ev.seq, ev.source, ev.correlation_id, std::move(ev.payload)};
        for (auto& h : handlers) h(em);
        return false;
    }

    // The auth.login answer arrived: install the session key (on success) and send the held calls.
    void login_answered(const std::optional<proto::Digest256>& key) {
        std::lock_guard<std::mutex> lock(send_mu);
        if (key) {
            session_key = key;
            next_seq = 1;
        }
        login_pending = false;
        std::lock_guard<std::mutex> plock(mu);  // order send_mu -> mu, as nowhere takes them the other way
        for (const auto& r : held)  // a call whose deadline passed meanwhile was already failed: never send it
            if (transport && pending.count(r.id))
                transport->send(session_key ? proto::sign_request(r, next_seq++, *session_key) : proto::encode(r));
        held.clear();
    }

    void sweep_deadlines() {
        std::vector<Completion> expired;
        {
            std::lock_guard<std::mutex> lock(mu);
            auto now = Clock::now();
            for (auto it = pending.begin(); it != pending.end();) {
                if (it->second.deadline <= now) {
                    expired.push_back(std::move(it->second.done));
                    it = pending.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (auto& d : expired) d(make_error(ErrorCode::DeadlineExceeded, "request deadline exceeded"));
    }

    void io_loop() {
        for (;;) {
            std::shared_ptr<ITransport> t;
            {
                std::lock_guard<std::mutex> lock(send_mu);
                t = transport;
            }
            {
                std::lock_guard<std::mutex> lock(mu);
                if (stopping) return;
            }
            if (!t) {
                if (!reconnect()) return;
                continue;
            }
            std::string text;
            auto st = t->receive(text, kPollInterval);
            if (st == ITransport::RecvStatus::Message) {
                if (handle(text)) connection_lost(t);  // SESSION_EXPIRED: reconnect and log in again
            } else if (st == ITransport::RecvStatus::Closed) connection_lost(t);
            sweep_deadlines();
        }
    }

    void send(const std::string& method, json params, const CallOptions& co, bool check_cap, Completion done) {
        if (!proto::is_valid_method_name(method)) {
            done(make_error(ErrorCode::InvalidRequest, "malformed method name"));
            return;
        }
        if (params.is_null()) params = json::object();
        if (!params.is_object()) {
            done(make_error(ErrorCode::InvalidRequest, "params must be a JSON object"));
            return;
        }
        proto::Request req;
        req.method = method;
        req.params = std::move(params);
        req.idempotency_key = co.idempotency_key;
        {
            std::lock_guard<std::mutex> lock(mu);
            if (state != ConnectionState::Connected && state != ConnectionState::Authenticated) {
                done(make_error(ErrorCode::TransportError, std::string("not connected (") + to_string(state) + ")"));
                return;
            }
            if (check_cap && state == ConnectionState::Authenticated) {
                if (const auto* mi = proto::find_method(method); mi && !mi->capability.empty()) {
                    for (const auto& c : caps)
                        if (c.id == mi->capability && !c.supported) {
                            done(make_error(ErrorCode::CapabilityUnsupported,
                                            "capability " + c.id + " is not supported by the provider"));
                            return;
                        }
                }
            }
            if (pending.size() >= proto::kMaxInFlight) {
                done(make_error(ErrorCode::RateLimited, "too many requests in flight"));
                return;
            }
            auto timeout = co.timeout.value_or(opts.request_timeout);
            auto ms = std::clamp<long long>(timeout.count(), 1, 3600000);
            req.deadline_ms = std::uint32_t(ms);
            req.id = "c-" + std::to_string(next_id++);
            pending.emplace(req.id, Pending{std::move(done), Clock::now() + std::chrono::milliseconds(ms)});
        }
        bool sent = false;
        {
            std::lock_guard<std::mutex> lock(send_mu);
            if (transport && login_pending) {
                held.push_back(std::move(req));
                sent = true;
            } else if (transport) {
                std::string text = session_key ? proto::sign_request(req, next_seq++, *session_key) : proto::encode(req);
                sent = transport->send(text);
                login_pending = sent && method == "auth.login";
            }
        }
        if (!sent) {
            Completion d;
            {
                std::lock_guard<std::mutex> lock(mu);
                auto it = pending.find(req.id);
                if (it == pending.end()) return;
                d = std::move(it->second.done);
                pending.erase(it);
            }
            d(make_error(ErrorCode::TransportError, "send failed"));
        }
    }
};

Client::Client() : impl_(std::make_unique<Impl>()) {}
Client::~Client() { disconnect(); }

Result<void> Client::connect(const ConnectionOptions& options) {
    std::thread finished;
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        if (impl_->state != ConnectionState::Disconnected)
            return make_error(ErrorCode::Conflict, "already connected; call disconnect() first");
        finished = std::move(impl_->io);  // I/O thread that gave up reconnecting
    }
    if (finished.joinable()) finished.join();
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        impl_->opts = options;
        impl_->creds = options.credentials;
        impl_->stopping = false;
        impl_->revoked = false;
    }
    impl_->set_state(ConnectionState::Connecting);
    auto e = impl_->open(options, options.credentials);
    if (!e) {
        impl_->set_state(ConnectionState::Disconnected);
        return e.error();
    }
    impl_->install(*e);
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        if (!impl_->stopping) {
            impl_->io = std::thread([this] { impl_->io_loop(); });
            return {};
        }
    }
    // disconnect() came after open(): it found nothing to close, and no I/O thread would end the requests.
    impl_->connection_lost(e->transport);
    return make_error(ErrorCode::TransportError, "disconnected while connecting");
}

void Client::disconnect() {
    std::thread io;
    std::shared_ptr<ITransport> connecting;
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        impl_->stopping = true;
        impl_->cv.notify_all();
        io = std::move(impl_->io);
        connecting = std::move(impl_->connecting);
    }
    if (connecting) connecting->close();
    auto close_transport = [this] {
        std::shared_ptr<ITransport> t;
        {
            std::lock_guard<std::mutex> lock(impl_->send_mu);
            t = std::move(impl_->transport);
            impl_->session_key.reset();
        }
        if (t) t->close();
    };
    close_transport();
    if (io.joinable()) io.join();
    close_transport();  // in case a reconnect installed one while we were stopping
    std::vector<std::pair<Completion, Error>> failed;
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        failed = impl_->take_all_pending(make_error(ErrorCode::Cancelled, "client disconnected"));
        impl_->hello.reset();
        impl_->caps.clear();
        impl_->granted = ScopeSet();
    }
    Impl::run(failed);
    impl_->set_state(ConnectionState::Disconnected);
}

ConnectionState Client::state() const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->state;
}

void Client::on_state_change(StateHandler handler) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->state_handler = std::move(handler);
}

std::optional<ServerHello> Client::hello() const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->hello;
}

std::vector<Capability> Client::capabilities() const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->caps;
}

std::optional<Capability> Client::capability(const std::string& id) const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    for (const auto& c : impl_->caps)
        if (c.id == id) return c;
    return std::nullopt;
}

ScopeSet Client::granted_scopes() const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->granted;
}

void Client::request_async(const std::string& method, json params, CallOptions opts, bool check_capability,
                           Completion done) {
    impl_->send(method, std::move(params), opts, check_capability, std::move(done));
}

Future<json> Client::call(const std::string& method, json params, CallOptions opts) {
    auto p = std::make_shared<std::promise<Result<json>>>();
    auto f = p->get_future();
    request_async(method, std::move(params), std::move(opts), false, [p](Result<json> r) { p->set_value(std::move(r)); });
    return f;
}

Future<PairingTicket> Client::pair_begin(const std::string& client_name, ClientKind kind, ScopeSet requested) {
    auto p = std::make_shared<std::promise<Result<PairingTicket>>>();
    auto f = p->get_future();
    auto fresh = fresh_nonce();
    if (!fresh) {
        p->set_value(make_error(ErrorCode::Internal, kNoRandom));
        return f;
    }
    std::string nonce = *fresh;
    if (requested.empty()) requested = proto::default_scopes(kind);
    json params = {{"client_name", client_name},
                   {"client_kind", std::string(proto::to_string(kind))},
                   {"requested_scopes", requested.to_strings()},
                   {"client_nonce", nonce}};
    request_async("auth.pair.begin", std::move(params), {}, false, [p, nonce](Result<json> r) {
        if (!r) return p->set_value(r.error());
        try {
            PairingTicket t;
            t.pairing_id = r->at("pairing_id").get<std::string>();
            t.expires_in_ms = r->at("expires_in_ms").get<std::uint32_t>();
            t.code_shown_on = r->value("code_shown_on", std::string("output"));
            t.client_nonce = nonce;
            p->set_value(std::move(t));
        } catch (const std::exception&) {
            p->set_value(make_error(ErrorCode::ProtocolError, "malformed auth.pair.begin result"));
        }
    });
    return f;
}

Future<PairingResult> Client::pair_complete(const PairingTicket& ticket, const std::string& code) {
    auto p = std::make_shared<std::promise<Result<PairingResult>>>();
    auto f = p->get_future();
    json params = {{"pairing_id", ticket.pairing_id},
                   {"proof", proto::pairing_proof(code, ticket.pairing_id, ticket.client_nonce)}};
    request_async("auth.pair.complete", std::move(params), {}, false, [p](Result<json> r) {
        if (!r) return p->set_value(r.error());
        try {
            PairingResult res;
            res.credentials.device_id = r->at("device_id").get<std::string>();
            res.credentials.device_secret = r->at("device_secret").get<std::string>();
            res.granted_scopes = detail::parse_scopes(r->at("granted_scopes"));  // unknown names ignored (PROTOCOL.md 9)
            if (!proto::is_lower_hex(res.credentials.device_secret, 64)) throw std::runtime_error("bad");
            p->set_value(std::move(res));
        } catch (const std::exception&) {
            p->set_value(make_error(ErrorCode::ProtocolError, "malformed auth.pair.complete result"));
        }
    });
    return f;
}

Future<LoginInfo> Client::login(const DeviceCredentials& credentials) {
    auto p = std::make_shared<std::promise<Result<LoginInfo>>>();
    auto f = p->get_future();
    auto h = hello();
    if (!h) {
        p->set_value(make_error(ErrorCode::TransportError, "not connected"));
        return f;
    }
    auto fresh = fresh_nonce();
    if (!fresh) {
        p->set_value(make_error(ErrorCode::Internal, kNoRandom));
        return f;
    }
    const std::string client_nonce = *fresh;
    auto proof = proto::login_proof(credentials.device_secret, h->server_nonce, client_nonce);
    auto key = proto::derive_session_key(credentials.device_secret, h->server_nonce, client_nonce);
    if (!proof || !key) {
        p->set_value(make_error(ErrorCode::InvalidRequest, "device_secret must be 64 hex chars"));
        return f;
    }
    json params = {{"device_id", credentials.device_id}, {"client_nonce", client_nonce}, {"proof", *proof}};
    Impl* impl = impl_.get();
    request_async("auth.login", std::move(params), {}, false, [p, impl, credentials, key](Result<json> r) {
        if (r.code() == ErrorCode::DeadlineExceeded) {
            // Outcome unknown: the server may be logged in, so the held calls must not go out unsigned.
            // Closing fails them with TRANSPORT_ERROR (retryable).
            std::shared_ptr<ITransport> t;
            {
                std::lock_guard<std::mutex> lock(impl->send_mu);
                t = impl->transport;
            }
            if (t) impl->connection_lost(t);
            return p->set_value(r.error());
        }
        if (!r) {
            impl->login_answered(std::nullopt);
            return p->set_value(r.error());
        }
        LoginInfo info;
        try {
            info = detail::parse_login(*r);
        } catch (const std::exception&) {
            impl->login_answered(std::nullopt);
            return p->set_value(make_error(ErrorCode::ProtocolError, "malformed auth.login result"));
        }
        impl->login_answered(key);
        {
            std::lock_guard<std::mutex> lock(impl->mu);
            impl->creds = credentials;
            impl->granted = info.granted_scopes;
            impl->caps = info.capabilities;
        }
        impl->set_state(ConnectionState::Authenticated);
        p->set_value(std::move(info));
    });
    return f;
}

Future<SubscriptionId> Client::subscribe(std::vector<std::string> patterns, EventHandler handler) {
    auto p = std::make_shared<std::promise<Result<SubscriptionId>>>();
    auto f = p->get_future();
    if (patterns.empty() || !handler) {
        p->set_value(make_error(ErrorCode::InvalidRequest, "patterns and handler are required"));
        return f;
    }
    for (const auto& pat : patterns)
        if (!proto::is_valid_event_pattern(pat)) {
            p->set_value(make_error(ErrorCode::InvalidRequest, "invalid event pattern: " + pat));
            return f;
        }
    SubscriptionId id;
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        id = impl_->next_sub++;
        impl_->subs.push_back({id, patterns, std::move(handler)});
    }
    Impl* impl = impl_.get();
    request_async("events.subscribe", json{{"events", patterns}}, {}, true, [p, impl, id](Result<json> r) {
        if (!r) {
            std::lock_guard<std::mutex> lock(impl->mu);
            impl->subs.erase(std::remove_if(impl->subs.begin(), impl->subs.end(),
                                            [id](const Impl::Sub& s) { return s.id == id; }),
                             impl->subs.end());
            return p->set_value(r.error());
        }
        p->set_value(id);
    });
    return f;
}

void Client::unsubscribe(SubscriptionId id) {
    std::vector<std::string> unused;
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        auto it = std::find_if(impl_->subs.begin(), impl_->subs.end(), [id](const Impl::Sub& s) { return s.id == id; });
        if (it == impl_->subs.end()) return;
        auto patterns = it->patterns;
        impl_->subs.erase(it);
        for (const auto& pat : patterns) {
            bool used = false;
            for (const auto& s : impl_->subs)
                used = used || std::find(s.patterns.begin(), s.patterns.end(), pat) != s.patterns.end();
            if (!used) unused.push_back(pat);
        }
    }
    if (!unused.empty()) request_async("events.unsubscribe", json{{"events", unused}}, {}, false, [](Result<json>) {});
}

}  // namespace nova
