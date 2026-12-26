// SPDX-License-Identifier: Apache-2.0
// Typed results of the domain APIs. Result shapes are documented in docs/API.md.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "nova/protocol/scopes.hpp"
#include "nova/protocol/types.hpp"

namespace nova {

using Scope = protocol::Scope;
using ScopeSet = protocol::ScopeSet;
using ClientKind = protocol::ClientKind;
using Capability = protocol::Capability;
using Job = protocol::Job;
using JobState = protocol::JobState;

struct DeviceCredentials {
    std::string device_id;
    std::string device_secret;  // 64 hex chars; store in secure storage, never log
};

struct PairingTicket {
    std::string pairing_id;
    std::string client_nonce;
    std::uint32_t expires_in_ms = 0;
    // Draft 1.2: "screen" when the console shows the code on its screen (approval of a privileged scope, PROTOCOL.md
    // §10.4, or nobody reads its output, §10.7), "output" otherwise; a 1.0 server omits it, which means "output".
    std::string code_shown_on = "output";
};

struct PairingResult {
    DeviceCredentials credentials;
    ScopeSet granted_scopes;
};

struct ServerHello {
    std::string server_nonce;
    std::string bridge_version;
    std::vector<std::string> protocol_versions;
    std::string provider;
    // The build that runs ("0.1.0-dev.3", "0.1.0-local"; PROTOCOL.md §4.3). Empty when the Bridge does not say. As
    // sent, at most 32 bytes: check its form before showing it. It only informs; decide nothing by it.
    std::string bridge_release;
};

struct LoginInfo {
    std::uint32_t session_expires_in_ms = 0;
    ScopeSet granted_scopes;
    std::vector<Capability> capabilities;
};

struct ProviderInfo {
    std::string id, name, version;
};

struct SystemInfo {
    std::string bridge_version;
    std::string protocol_version;
    std::string platform;                 // ps4 | ps5 | host
    std::optional<std::string> firmware;  // absent before login
    std::optional<ProviderInfo> provider; // absent before login
    std::string bridge_release;           // as ServerHello's
};

struct SystemStatus {
    std::uint64_t uptime_ms = 0;
    std::uint32_t connections = 0;
    bool lan_enabled = false;
};

struct HealthCheck {
    std::string id, status, message;
};

struct Health {
    std::string status;  // ok | degraded | failing
    std::vector<HealthCheck> checks;
};

struct PageRequest {
    std::optional<std::string> cursor;
    std::optional<std::uint32_t> limit;  // 1..200
};

template <typename T>
struct Page {
    std::vector<T> items;
    std::optional<std::string> next_cursor;  // absent on the last page
};

struct Game {
    std::string title_id;
    std::string name;
    std::optional<std::string> started_at;  // games.getActive only
};

struct SessionInfo {
    std::string session_id;
    std::string device_id;
    std::string client_name;
    std::string client_kind;
    std::string started_at;
    bool active = true;
};

struct PluginInfo {
    std::string id, name, version;
    bool enabled = false;
    bool loaded = false;
};

struct Metric {
    std::string id;
    std::optional<double> value;  // null when quality == unavailable
    std::string unit;
    std::string ts;
    std::string quality;  // measured | estimated | unavailable
    std::string source;
};

// Draft 1.2 (PROTOCOL.md §10.6). Both numbers are set when the disk is available and neither when it is not.
struct DiskSpace {
    std::string disk;
    bool available = false;
    std::optional<std::uint64_t> free_bytes, total_bytes;
};

// Draft 1.2 (PROTOCOL.md §10.8). A user signed in on the console now. The account id is private: do not log it.
struct RemotePlayUser {
    std::int32_t user_id = 0;
    std::string name;  // may be empty
    std::optional<std::string> account_id;  // base64 of 8 little-endian bytes, as a Remote Play client sends it
    bool no_account = false;  // the console says there is none; false without account_id: it did not say
    bool foreground = false;
};

// The PIN of a Remote Play registration (draft 1.2, PROTOCOL.md §10.8): a secret while it lives.
struct RemotePlayPin {
    std::string pin;  // 8 digits
    std::uint32_t expires_in_s = 0;
};

struct Profile {
    std::string id, name, description;
    bool active = false;
};

struct LogEntry {
    std::string ts, level, message, source;
};

struct Notification {
    std::string id, ts, level, title, message;
    bool acknowledged = false;
};

struct DeviceInfo {
    std::string device_id;
    std::string client_name;
    std::string client_kind;
    ScopeSet granted_scopes;
    std::string paired_at;
};

struct EventMessage {
    std::string name;
    std::string event_id;
    std::string ts;
    std::uint64_t seq = 0;
    std::string source;
    std::optional<std::string> correlation_id;
    nlohmann::json payload;
    // For job.* events: the job carried as payload.
    std::optional<Job> job() const { return protocol::job_from_json(payload); }
};

}  // namespace nova
