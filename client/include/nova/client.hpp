// SPDX-License-Identifier: Apache-2.0
// nova::Client - C++ client for the NOVA Bridge protocol (docs/PROTOCOL.md).
//
// Threading: all public methods are thread-safe. Futures are fulfilled and
// event/state callbacks are invoked on the client's internal I/O thread; do
// not block in callbacks (and never wait on another nova future there).
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "nova/result.hpp"
#include "nova/transport.hpp"
#include "nova/types.hpp"

namespace nova {

using namespace std::chrono_literals;

struct ReconnectPolicy {
    bool enabled = true;
    std::chrono::milliseconds initial_delay = 250ms;
    std::chrono::milliseconds max_delay = 10s;
    double multiplier = 2.0;
    double jitter = 0.5;   // each delay is scaled by a random factor in [1 - jitter, 1]
    int max_attempts = 0;  // 0 = unlimited (until disconnect())
};

struct ConnectionOptions {
    Endpoint endpoint;  // host, port (7710), path (/nova/v1)
    // When set, connect() logs in and reconnects log in again. When absent the
    // connection is anonymous (pairing, login, reduced system.getInfo only).
    std::optional<DeviceCredentials> credentials;
    ClientKind client_kind = ClientKind::Desktop;
    std::string client_name = "nova-sdk";
    std::chrono::milliseconds connect_timeout = 5s;
    std::chrono::milliseconds request_timeout = 10s;  // default per-request deadline
    ReconnectPolicy reconnect;
    TransportFactory transport_factory;  // empty: make_websocket_transport()
};

enum class ConnectionState { Disconnected, Connecting, Connected, Authenticated, Reconnecting };
const char* to_string(ConnectionState s);

struct CallOptions {
    std::optional<std::chrono::milliseconds> timeout;  // default: ConnectionOptions::request_timeout
    std::optional<std::string> idempotency_key;
};

using EventHandler = std::function<void(const EventMessage&)>;
using StateHandler = std::function<void(ConnectionState)>;
using SubscriptionId = std::uint64_t;

template <typename T>
using Future = std::future<Result<T>>;

class Client;

// Domain APIs: thin typed wrappers, obtained from Client (e.g. client.system()).
// They hold a reference to the Client, which must outlive them.
class SystemApi {
public:
    explicit SystemApi(Client& c) : c_(c) {}
    Future<SystemInfo> get_info();
    Future<SystemStatus> get_status();
    Future<std::vector<Capability>> get_capabilities();
    Future<Health> get_health();
private:
    Client& c_;
};

class GamesApi {
public:
    explicit GamesApi(Client& c) : c_(c) {}
    Future<std::optional<Game>> get_active();
    Future<Page<Game>> get_library(PageRequest page = {});
private:
    Client& c_;
};

class SessionsApi {
public:
    explicit SessionsApi(Client& c) : c_(c) {}
    Future<std::vector<SessionInfo>> list();
    Future<SessionInfo> get_active();  // the calling session
private:
    Client& c_;
};

class PluginsApi {
public:
    explicit PluginsApi(Client& c) : c_(c) {}
    Future<std::vector<PluginInfo>> list();
    Future<PluginInfo> get_info(const std::string& id);
    Future<Health> get_health(const std::string& id);
    Future<Job> set_enabled(const std::string& id, bool enabled, CallOptions opts = {});
private:
    Client& c_;
};

class TelemetryApi {
public:
    explicit TelemetryApi(Client& c) : c_(c) {}
    Future<std::vector<Metric>> get_metrics();
private:
    Client& c_;
};

class StorageApi {
public:
    explicit StorageApi(Client& c) : c_(c) {}
    // Draft 1.2. `disk` is one of protocol::kDiskNames; any other name fails with INVALID_REQUEST and is not sent.
    Future<DiskSpace> get_space(const std::string& disk);
private:
    Client& c_;
};

// Draft 1.2 (PROTOCOL.md §10.8), scope PAIR_REMOTE_PLAY.
class RemotePlayApi {
public:
    explicit RemotePlayApi(Client& c) : c_(c) {}
    Future<std::vector<RemotePlayUser>> users();
    // Keep the connection open until register_end(): the PIN ends with it.
    Future<RemotePlayPin> register_begin();
    // Only after the registration handshake has ended, or to give up: before that it makes the console refuse the
    // handshake. nullopt: the console did not say whether a device was registered.
    Future<std::optional<bool>> register_end();
private:
    Client& c_;
};

class ProfilesApi {
public:
    explicit ProfilesApi(Client& c) : c_(c) {}
    Future<std::vector<Profile>> list();
    Future<Profile> get(const std::string& id);
    Future<void> apply(const std::string& id);
    Future<void> reset();
private:
    Client& c_;
};

class DiagnosticsApi {
public:
    explicit DiagnosticsApi(Client& c) : c_(c) {}
    Future<Health> get_health();
    Future<Page<LogEntry>> get_logs(PageRequest page = {}, std::optional<std::string> level = std::nullopt);
    Future<Job> get_report(CallOptions opts = {});
private:
    Client& c_;
};

class NotificationsApi {
public:
    explicit NotificationsApi(Client& c) : c_(c) {}
    Future<std::vector<Notification>> list();
    Future<void> acknowledge(const std::string& id);
private:
    Client& c_;
};

class JobsApi {
public:
    explicit JobsApi(Client& c) : c_(c) {}
    Future<Job> get(const std::string& job_id);
    Future<std::vector<Job>> list();
    Future<Job> cancel(const std::string& job_id);  // may answer Running: it ends later, with job.cancelled (PROTOCOL.md 7)
private:
    Client& c_;
};

class DevicesApi {
public:
    explicit DevicesApi(Client& c) : c_(c) {}
    Future<std::vector<DeviceInfo>> list();
    Future<void> revoke(const std::string& device_id);
private:
    Client& c_;
};

class Client {
public:
    Client();
    ~Client();  // disconnects
    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    // Blocking: opens the transport, waits for `hello` and, if credentials are
    // set, logs in. Errors: TRANSPORT_ERROR, UNAUTHENTICATED, DEADLINE_EXCEEDED,
    // CONFLICT (already connected). Reconnect only applies after a successful connect().
    Result<void> connect(const ConnectionOptions& options);
    // Stops reconnecting, closes the connection, fails pending requests with CANCELLED.
    void disconnect();

    ConnectionState state() const;
    void on_state_change(StateHandler handler);
    std::optional<ServerHello> hello() const;

    // ---- pairing and login (§4.2, §4.3) on an anonymous connection
    Future<PairingTicket> pair_begin(const std::string& client_name, ClientKind kind,
                                     ScopeSet requested = ScopeSet());  // empty: kind defaults
    // `code`: the 6-digit code from the provider's local output channel (PROTOCOL.md 4.2), or from the console's screen
    // when ticket.code_shown_on is "screen".
    Future<PairingResult> pair_complete(const PairingTicket& ticket, const std::string& code);
    // Logs in on the current connection and keeps the credentials for reconnects.
    Future<LoginInfo> login(const DeviceCredentials& credentials);

    // ---- negotiated session (valid while Authenticated)
    std::vector<Capability> capabilities() const;
    std::optional<Capability> capability(const std::string& id) const;
    ScopeSet granted_scopes() const;

    // ---- generic request (escape hatch for methods without a typed wrapper)
    Future<nlohmann::json> call(const std::string& method, nlohmann::json params = nlohmann::json::object(),
                                CallOptions opts = {});

    // ---- events
    // Registers `handler` for `patterns` (exact names, "job.*", "*") and sends
    // events.subscribe. Subscriptions are restored after a reconnect.
    Future<SubscriptionId> subscribe(std::vector<std::string> patterns, EventHandler handler);
    // Removes the handler; sends events.unsubscribe for patterns no longer used.
    void unsubscribe(SubscriptionId id);

    SystemApi system() { return SystemApi(*this); }
    GamesApi games() { return GamesApi(*this); }
    SessionsApi sessions() { return SessionsApi(*this); }
    PluginsApi plugins() { return PluginsApi(*this); }
    TelemetryApi telemetry() { return TelemetryApi(*this); }
    StorageApi storage() { return StorageApi(*this); }
    RemotePlayApi remoteplay() { return RemotePlayApi(*this); }
    ProfilesApi profiles() { return ProfilesApi(*this); }
    DiagnosticsApi diagnostics() { return DiagnosticsApi(*this); }
    NotificationsApi notifications() { return NotificationsApi(*this); }
    JobsApi jobs() { return JobsApi(*this); }
    DevicesApi devices() { return DevicesApi(*this); }

    struct Impl;

    // Internal: completion-callback request used by the typed APIs and the C ABI.
    // `check_capability` fails fast with CAPABILITY_UNSUPPORTED when the
    // negotiated manifest says the method's capability is not supported.
    using Completion = std::function<void(Result<nlohmann::json>)>;
    void request_async(const std::string& method, nlohmann::json params, CallOptions opts, bool check_capability,
                       Completion done);

private:
    std::unique_ptr<Impl> impl_;
};

}  // namespace nova
