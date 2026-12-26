// SPDX-License-Identifier: Apache-2.0
// Mock NOVA Bridge: the server side of docs/PROTOCOL.md backed by JSON
// fixtures. For SDK tests and for app developers without a console. It is not
// the real Bridge and has no access to any console.
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "nova/result.hpp"
#include "nova/transport.hpp"
#include "nova/types.hpp"

namespace nova::mock {

using namespace std::chrono_literals;

struct MockBridgeConfig {
    // Directory with system.json, capabilities.json and optional library.json,
    // plugins.json, profiles.json, telemetry.json, diagnostics.json, notifications.json, remoteplay.json.
    std::string fixtures_dir;
    // Fixed 6-digit pairing code (handy for tests); random per pairing when empty.
    std::optional<std::string> pairing_code;
    // Simulates the console user approving MANAGE_PLUGINS / ADMIN_OPERATIONS and, draft 1.2, READ_KERNEL_LOG / PAIR_REMOTE_PLAY.
    bool approve_privileged_scopes = false;
    // Draft 1.2 (PROTOCOL.md 10.4): approval by on-screen code. A pairing that requests a privileged scope gets
    // its code through on_screen_code (the simulated console screen) instead of on_pairing_code, and the code
    // is the approval. Off by default.
    bool screen_approval = false;
    // Draft 1.2 (PROTOCOL.md 10.7): the output channel is closed, as when the payload loader's connection has ended.
    // Every code then goes through on_screen_code; without one, auth.pair.begin answers CAPABILITY_UNAVAILABLE.
    bool output_closed = false;
    // Testing aid, off by default: report telemetry.metrics as unsupported and games.library as supported but
    // unavailable, so clients and nova-conformance can exercise CAPABILITY_UNSUPPORTED / CAPABILITY_UNAVAILABLE,
    // and add a capability that needs a made-up scope, which they skip (PROTOCOL.md 9).
    bool unavailable_sample = false;
    std::chrono::milliseconds job_step_interval = 100ms;
    int job_steps = 4;  // progress events per job
    std::chrono::milliseconds session_ttl = 1h;
    std::chrono::milliseconds pairing_ttl = 120s;
    std::chrono::milliseconds register_ttl = 120s;  // draft 1.2: the PIN of remoteplay.register.begin (PROTOCOL.md 10.8)
    bool rate_limits = true;  // 20 req/s (burst 40) per connection, 5 failed auth attempts/min per address, and the draft 1.2 limits
    std::size_t max_connections = 32;  // PROTOCOL.md 1: 8..64; beyond it HTTP 503 + Retry-After
    std::chrono::milliseconds prelogin_timeout = 30s;  // PROTOCOL.md 1: close if not logged in by then
    // Diagnostic log lines (never contain secrets, proofs or macs).
    std::function<void(const std::string&)> log;
    // The provider's local output channel (PROTOCOL.md 4.2): receives the pairing code and the client name.
    std::function<void(const std::string& code, const std::string& client_name)> on_pairing_code;
    // Draft 1.2: the simulated console screen for screen_approval and output_closed: code, client name, and the
    // privileged scopes that entering the code approves (often none).
    std::function<void(const std::string& code, const std::string& client_name, const std::vector<std::string>& scopes)> on_screen_code;
    // Draft 1.2 (PROTOCOL.md 10.3, 10.8): the simulated console screen for console.notify and for the notice of
    // remoteplay.register.begin (the text as shown).
    std::function<void(const std::string& shown)> on_notice;
};

class MockBridge final : public InProcessServer {
public:
    // Throws std::runtime_error if a fixture file is unreadable or malformed.
    explicit MockBridge(MockBridgeConfig config);
    ~MockBridge() override;
    MockBridge(const MockBridge&) = delete;
    MockBridge& operator=(const MockBridge&) = delete;

    // In-process transport connected to this bridge.
    std::unique_ptr<ITransport> make_transport();
    TransportFactory transport_factory();

    // WebSocket server on host:port (port 0 = ephemeral). Returns the bound port.
    Result<std::uint16_t> listen(const std::string& host, std::uint16_t port);
    // Stops the TCP server and closes every connection. Called by the destructor.
    void stop();

    // ---- controls for tests and demos
    DeviceCredentials add_device(const std::string& client_name, ClientKind kind, ScopeSet scopes);
    void emit_event(const std::string& name, nlohmann::json payload,
                    std::optional<std::string> correlation_id = std::nullopt);
    void drop_connections();  // simulates a network failure
    void set_capability(const Capability& capability);  // replace/add by id (granted is computed)
    void set_method_delay(const std::string& method, std::chrono::milliseconds delay);
    // Draft 1.2 (PROTOCOL.md 10.6): replaces the simulated disks of fixtures/disks.json, same shape as its "disks":
    // {NAME: {"free_bytes": N, "total_bytes": N}}, or {NAME: {"fails": true}} for a read that fails. A disk left
    // out is absent; internal left out fails, because it is never absent.
    void set_disks(nlohmann::json disks);
    // Draft 1.2 (PROTOCOL.md 10.8): replaces fixtures/remoteplay.json, same shape: {"users": [...], "registered":
    // true|false|null, "refuses": "0x..."}; with "refuses" the console gives no PIN and says why with that code.
    void set_remoteplay(nlohmann::json remoteplay);
    // Simulates the console's homebrew provider being replaced: hello `provider` and system.getInfo `provider`.
    void set_provider(const ProviderInfo& provider);
    std::optional<std::string> pending_pairing_code() const;
    std::size_t connection_count() const;

    // ---- InProcessServer
    std::optional<std::uint64_t> on_open(Peer peer) override;
    void on_message(std::uint64_t connection, const std::string& text) override;
    void on_close(std::uint64_t connection) override;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace nova::mock
