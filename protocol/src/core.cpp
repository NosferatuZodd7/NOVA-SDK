// SPDX-License-Identifier: Apache-2.0
// Error codes, scopes, timestamps, capability/job conversions and the method table.
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>

#include "nova/protocol/errors.hpp"
#include "nova/protocol/methods.hpp"
#include "nova/protocol/scopes.hpp"
#include "nova/protocol/types.hpp"
#include "nova/protocol/version.hpp"

namespace nova::protocol {

using nlohmann::json;

// ---------------------------------------------------------------- errors

namespace {
struct CodeName { ErrorCode code; std::string_view name; bool retryable; };
constexpr std::array<CodeName, 20> kCodes = {{
    {ErrorCode::InvalidRequest, "INVALID_REQUEST", false},
    {ErrorCode::UnsupportedVersion, "UNSUPPORTED_VERSION", false},
    {ErrorCode::MethodNotFound, "METHOD_NOT_FOUND", false},
    {ErrorCode::Unauthenticated, "UNAUTHENTICATED", false},
    {ErrorCode::PermissionDenied, "PERMISSION_DENIED", false},
    {ErrorCode::CapabilityUnsupported, "CAPABILITY_UNSUPPORTED", false},
    {ErrorCode::CapabilityUnavailable, "CAPABILITY_UNAVAILABLE", true},
    {ErrorCode::NotFound, "NOT_FOUND", false},
    {ErrorCode::Conflict, "CONFLICT", false},
    {ErrorCode::RateLimited, "RATE_LIMITED", true},
    {ErrorCode::PayloadTooLarge, "PAYLOAD_TOO_LARGE", false},
    {ErrorCode::DeadlineExceeded, "DEADLINE_EXCEEDED", true},
    {ErrorCode::BackendError, "BACKEND_ERROR", true},
    {ErrorCode::Internal, "INTERNAL", false},
    {ErrorCode::ReplayDetected, "REPLAY_DETECTED", false},
    {ErrorCode::SessionExpired, "SESSION_EXPIRED", false},
    {ErrorCode::TransportError, "TRANSPORT_ERROR", true},
    {ErrorCode::Cancelled, "CANCELLED", false},
    {ErrorCode::ProtocolError, "PROTOCOL_ERROR", false},
    {ErrorCode::Unknown, "UNKNOWN", false},
}};
}  // namespace

std::string_view to_string(ErrorCode code) {
    for (const auto& c : kCodes)
        if (c.code == code) return c.name;
    return "UNKNOWN";
}

bool is_wire_code(ErrorCode code) { return int(code) >= 1 && int(code) <= 16; }

std::optional<ErrorCode> error_code_from_string(std::string_view s) {
    for (const auto& c : kCodes)
        if (c.name == s && is_wire_code(c.code)) return c.code;
    return std::nullopt;
}

bool default_retryable(ErrorCode code) {
    for (const auto& c : kCodes)
        if (c.code == code) return c.retryable;
    return false;
}

json to_json(const ErrorInfo& e) {
    return json{{"code", std::string(to_string(e.code))},
                {"message", e.message},
                {"retryable", e.retryable},
                {"details", e.details.is_object() ? e.details : json::object()}};
}

std::optional<ErrorInfo> error_info_from_json(const json& j) {
    if (!j.is_object()) return std::nullopt;
    auto code = j.find("code");
    auto msg = j.find("message");
    auto retry = j.find("retryable");
    if (code == j.end() || !code->is_string() || msg == j.end() || !msg->is_string() || retry == j.end() ||
        !retry->is_boolean())
        return std::nullopt;
    ErrorInfo e;
    e.code = error_code_from_string(code->get<std::string>()).value_or(ErrorCode::Unknown);
    e.message = msg->get<std::string>();
    e.retryable = retry->get<bool>();
    auto d = j.find("details");
    if (d != j.end()) {
        if (!d->is_object()) return std::nullopt;
        e.details = *d;
    }
    return e;
}

// ---------------------------------------------------------------- scopes

namespace {
constexpr std::array<std::string_view, kScopeCount> kScopeNames = {
    "READ_SYSTEM", "READ_LIBRARY", "READ_TELEMETRY", "READ_DIAGNOSTICS", "MEDIA_STREAM",
    "MEDIA_EXPORT", "MANAGE_PLUGINS", "MANAGE_PROFILES", "MANAGE_JOBS", "ADMIN_OPERATIONS",
    "READ_FILES", "READ_KERNEL_LOG", "NOTIFY_CONSOLE", "READ_DISCOVERY", "PAIR_REMOTE_PLAY"};
}

std::string_view to_string(Scope s) { return kScopeNames[std::size_t(s)]; }

std::optional<Scope> scope_from_string(std::string_view s) {
    for (std::size_t i = 0; i < kScopeNames.size(); ++i)
        if (kScopeNames[i] == s) return Scope(i);
    return std::nullopt;
}

std::vector<std::string> ScopeSet::to_strings() const {
    std::vector<std::string> out;
    for (int i = 0; i < kScopeCount; ++i)
        if (has(Scope(i))) out.emplace_back(kScopeNames[std::size_t(i)]);
    return out;
}

std::optional<ScopeSet> ScopeSet::from_strings(const std::vector<std::string>& names) {
    ScopeSet set;
    for (const auto& n : names) {
        auto s = scope_from_string(n);
        if (!s) return std::nullopt;
        set.add(*s);
    }
    return set;
}

std::string_view to_string(ClientKind k) { return k == ClientKind::Tv ? "tv" : "desktop"; }

std::optional<ClientKind> client_kind_from_string(std::string_view s) {
    if (s == "tv") return ClientKind::Tv;
    if (s == "desktop") return ClientKind::Desktop;
    return std::nullopt;
}

ScopeSet default_scopes(ClientKind kind) {
    ScopeSet tv{Scope::ReadSystem, Scope::ReadLibrary, Scope::ReadTelemetry, Scope::ReadDiagnostics,
                Scope::MediaStream};
    if (kind == ClientKind::Tv) return tv;
    return tv.unite(ScopeSet{Scope::MediaExport, Scope::ManageProfiles, Scope::ManageJobs});
}

ScopeSet privileged_scopes() {
    return ScopeSet{Scope::ManagePlugins, Scope::AdminOperations, Scope::ReadKernelLog, Scope::PairRemotePlay};
}

ScopeSet opt_in_scopes() { return ScopeSet{Scope::ReadFiles, Scope::NotifyConsole, Scope::ReadDiscovery}; }

// ---------------------------------------------------------------- time

std::int64_t now_unix_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

std::string format_timestamp(std::int64_t unix_ms) {
    // Civil-from-days (H. Hinnant), avoids non-portable gmtime_r.
    std::int64_t ms = ((unix_ms % 1000) + 1000) % 1000;
    std::int64_t secs = (unix_ms - ms) / 1000;
    std::int64_t days = secs >= 0 ? secs / 86400 : (secs - 86399) / 86400;
    std::int64_t sod = secs - days * 86400;
    std::int64_t z = days + 719468;
    std::int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    std::int64_t doe = z - era * 146097;
    std::int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    std::int64_t y = yoe + era * 400;
    std::int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    std::int64_t mp = (5 * doy + 2) / 153;
    std::int64_t d = doy - (153 * mp + 2) / 5 + 1;
    std::int64_t m = mp < 10 ? mp + 3 : mp - 9;
    if (m <= 2) ++y;
    char buf[96];  // generous: silences -Wformat-truncation for 64-bit fields
    std::snprintf(buf, sizeof buf, "%04lld-%02lld-%02lldT%02lld:%02lld:%02lld.%03lldZ", (long long)y, (long long)m,
                  (long long)d, (long long)(sod / 3600), (long long)(sod / 60 % 60), (long long)(sod % 60),
                  (long long)ms);
    return buf;
}

std::string now_timestamp() { return format_timestamp(now_unix_ms()); }

// ---------------------------------------------------------------- capability

json to_json(const Capability& c) {
    json j{{"id", c.id},
           {"supported", c.supported},
           {"available", c.available},
           {"permission_required", c.permission_required ? json(std::string(to_string(*c.permission_required)))
                                                          : json(nullptr)},
           {"granted", c.granted},
           {"provider", c.provider},
           {"platforms", c.platforms},
           {"limitations", c.limitations},
           {"version", c.version}};
    if (c.deprecated) j["deprecated"] = true;
    return j;
}

namespace {
bool get_string_array(const json& j, const char* key, std::vector<std::string>& out) {
    auto it = j.find(key);
    if (it == j.end() || !it->is_array()) return false;
    for (const auto& v : *it) {
        if (!v.is_string()) return false;
        out.push_back(v.get<std::string>());
    }
    return true;
}
bool get_bool(const json& j, const char* key, bool& out) {
    auto it = j.find(key);
    if (it == j.end() || !it->is_boolean()) return false;
    out = it->get<bool>();
    return true;
}
bool get_string(const json& j, const char* key, std::string& out) {
    auto it = j.find(key);
    if (it == j.end() || !it->is_string()) return false;
    out = it->get<std::string>();
    return true;
}
}  // namespace

std::optional<Capability> capability_from_json(const json& j) {
    if (!j.is_object()) return std::nullopt;
    Capability c;
    if (!get_string(j, "id", c.id) || c.id.empty() || !get_bool(j, "supported", c.supported) ||
        !get_bool(j, "available", c.available) || !get_bool(j, "granted", c.granted) ||
        !get_string(j, "provider", c.provider) || !get_string_array(j, "platforms", c.platforms) ||
        !get_string_array(j, "limitations", c.limitations) || !get_string(j, "version", c.version))
        return std::nullopt;
    auto pr = j.find("permission_required");
    if (pr == j.end()) return std::nullopt;
    if (pr->is_string()) {
        c.permission_required = scope_from_string(pr->get<std::string>());
        if (!c.permission_required) return std::nullopt;
    } else if (!pr->is_null()) {
        return std::nullopt;
    }
    auto dep = j.find("deprecated");
    if (dep != j.end()) {
        if (!dep->is_boolean()) return std::nullopt;
        c.deprecated = dep->get<bool>();
    }
    return c;
}

bool needs_unknown_scope(const json& j) {
    if (!j.is_object() || !j.contains("permission_required") || !j["permission_required"].is_string() ||
        scope_from_string(j["permission_required"].get<std::string>()))
        return false;
    json known = j;
    known["permission_required"] = nullptr;
    return capability_from_json(known).has_value();
}

// ---------------------------------------------------------------- jobs

namespace {
constexpr std::array<std::string_view, 5> kJobStates = {"queued", "running", "completed", "failed", "cancelled"};
}

std::string_view to_string(JobState s) { return kJobStates[std::size_t(s)]; }

std::optional<JobState> job_state_from_string(std::string_view s) {
    for (std::size_t i = 0; i < kJobStates.size(); ++i)
        if (kJobStates[i] == s) return JobState(i);
    return std::nullopt;
}

std::string_view job_event_name(JobState s, bool progress_update) {
    switch (s) {
        case JobState::Queued:
        case JobState::Running: return progress_update ? "job.progress" : "job.started";
        case JobState::Completed: return "job.completed";
        case JobState::Failed: return "job.failed";
        case JobState::Cancelled: return "job.cancelled";
    }
    return "job.progress";
}

json to_json(const Job& j) {
    json o{{"job_id", j.job_id},       {"kind", j.kind},           {"state", std::string(to_string(j.state))},
           {"progress", j.progress},   {"phase", j.phase},         {"created_at", j.created_at},
           {"updated_at", j.updated_at}};
    if (j.result) o["result"] = *j.result;
    if (j.error) o["error"] = to_json(*j.error);
    return o;
}

std::optional<Job> job_from_json(const json& o) {
    if (!o.is_object()) return std::nullopt;
    Job j;
    std::string state;
    if (!get_string(o, "job_id", j.job_id) || j.job_id.empty() || !get_string(o, "kind", j.kind) ||
        !get_string(o, "state", state) || !get_string(o, "phase", j.phase) ||
        !get_string(o, "created_at", j.created_at) || !get_string(o, "updated_at", j.updated_at))
        return std::nullopt;
    auto st = job_state_from_string(state);
    if (!st) return std::nullopt;
    j.state = *st;
    auto p = o.find("progress");
    if (p == o.end() || !p->is_number()) return std::nullopt;
    j.progress = p->get<double>();
    if (j.progress < 0.0 || j.progress > 1.0) return std::nullopt;
    auto r = o.find("result");
    if (r != o.end() && !r->is_null()) j.result = *r;
    auto e = o.find("error");
    if (e != o.end() && !e->is_null()) {
        j.error = error_info_from_json(*e);
        if (!j.error) return std::nullopt;
    }
    return j;
}

// ---------------------------------------------------------------- methods

const std::vector<MethodInfo>& all_methods() {
    using S = Scope;
    static const std::vector<MethodInfo> methods = {
        {"auth.pair.begin", std::nullopt, "", true, false},
        {"auth.pair.complete", std::nullopt, "", true, false},
        {"auth.login", std::nullopt, "", true, false},
        {"auth.devices.list", S::AdminOperations, "auth.devices", false, false},
        {"auth.devices.revoke", S::AdminOperations, "auth.devices", false, false},
        {"system.getInfo", S::ReadSystem, "system.info", true, false},
        {"system.getStatus", S::ReadSystem, "system.status", false, false},
        {"system.getCapabilities", S::ReadSystem, "system.capabilities", false, false},
        {"system.getHealth", S::ReadSystem, "system.health", false, false},
        {"games.getActive", S::ReadLibrary, "games.active", false, false},
        {"games.getLibrary", S::ReadLibrary, "games.library", false, false},
        {"sessions.list", S::ReadSystem, "sessions", false, false},
        {"sessions.getActive", S::ReadSystem, "sessions", false, false},
        {"plugins.list", S::ReadSystem, "plugins.read", false, false},
        {"plugins.getInfo", S::ReadSystem, "plugins.read", false, false},
        {"plugins.getHealth", S::ReadSystem, "plugins.read", false, false},
        {"plugins.setEnabled", S::ManagePlugins, "plugins.manage", false, true},
        {"telemetry.getMetrics", S::ReadTelemetry, "telemetry.metrics", false, false},
        {"profiles.list", S::ReadSystem, "profiles", false, false},
        {"profiles.get", S::ReadSystem, "profiles", false, false},
        {"profiles.apply", S::ManageProfiles, "profiles", false, false},
        {"profiles.reset", S::ManageProfiles, "profiles", false, false},
        {"diagnostics.getHealth", S::ReadDiagnostics, "diagnostics", false, false},
        {"diagnostics.getLogs", S::ReadDiagnostics, "diagnostics", false, false},
        {"diagnostics.getReport", S::ReadDiagnostics, "diagnostics", false, true},
        {"notifications.list", S::ReadSystem, "notifications", false, false},
        {"notifications.acknowledge", S::ReadSystem, "notifications", false, false},
        {"events.subscribe", S::ReadSystem, "events", false, false},
        {"events.unsubscribe", S::ReadSystem, "events", false, false},
        {"jobs.get", S::ReadSystem, "jobs", false, false},
        {"jobs.list", S::ReadSystem, "jobs", false, false},
        {"jobs.cancel", S::ManageJobs, "jobs", false, false},
        // Draft 1.2 (PROTOCOL.md §10): not released, needs hardware test.
        {"files.roots", S::ReadFiles, "files.read", false, false},
        {"files.list", S::ReadFiles, "files.read", false, false},
        {"files.stat", S::ReadFiles, "files.read", false, false},
        {"klog.read", S::ReadKernelLog, "klog.read", false, false},
        {"console.notify", S::NotifyConsole, "console.notify", false, false},
        {"discovery.probe", S::ReadDiscovery, "discovery.probe", false, false},
        {"storage.getSpace", S::ReadTelemetry, "storage.space", false, false},
        {"remoteplay.users", S::PairRemotePlay, "remoteplay.users", false, false},
        {"remoteplay.register.begin", S::PairRemotePlay, "remoteplay.register", false, false},
        {"remoteplay.register.end", S::PairRemotePlay, "remoteplay.register", false, false},
    };
    return methods;
}

const MethodInfo* find_method(std::string_view name) {
    for (const auto& m : all_methods())
        if (m.name == name) return &m;
    return nullptr;
}

const std::vector<std::string_view>& all_event_names() {
    static const std::vector<std::string_view> names = {
        "hello", "device.connected", "device.disconnected", "game.launching", "game.started", "game.exited",
        "plugin.loaded", "plugin.failed", "session.started", "session.ended",
        "storage.changed", "system.warning", "system.health_changed", "job.started", "job.progress",
        "job.completed", "job.failed", "job.cancelled", "update.completed",
        "files.roots_changed"};  // draft 1.2
    return names;
}

bool is_valid_event_pattern(std::string_view p) {
    if (p.empty() || p.size() > 128) return false;
    if (p == "*") return true;
    for (std::size_t i = 0; i < p.size(); ++i) {
        char c = p[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' ||
                  (c == '*' && i + 1 == p.size() && i > 0 && p[i - 1] == '.');
        if (!ok) return false;
    }
    return p.front() != '.' && p.find("..") == std::string_view::npos;
}

bool event_pattern_matches(std::string_view pattern, std::string_view name) {
    if (pattern == "*") return true;
    if (pattern.size() >= 2 && pattern.substr(pattern.size() - 2) == ".*") {
        auto prefix = pattern.substr(0, pattern.size() - 1);  // keeps the dot
        return name.size() > prefix.size() && name.substr(0, prefix.size()) == prefix;
    }
    return pattern == name;
}

}  // namespace nova::protocol
