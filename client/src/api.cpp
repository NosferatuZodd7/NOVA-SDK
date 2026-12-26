// SPDX-License-Identifier: Apache-2.0
// Typed domain APIs and their result parsers.
#include <limits>
#include <stdexcept>

#include "nova/client.hpp"
#include "nova/protocol/crypto.hpp"
#include "nova/protocol/envelope.hpp"
#include "parse.hpp"

namespace nova {

using nlohmann::json;

namespace detail {

namespace {
std::string str(const json& j, const char* k) { return j.at(k).get<std::string>(); }
std::string opt_str(const json& j, const char* k) {
    auto it = j.find(k);
    return it != j.end() && it->is_string() ? it->get<std::string>() : std::string();
}
// PROTOCOL.md 4.3: optional and only informs, so what cannot be one counts as absent, never as an error.
std::string bridge_release(const json& j) {
    std::string s = opt_str(j, "bridge_release");
    return s.size() <= 32 ? s : std::string();
}
bool opt_bool(const json& j, const char* k, bool def = false) {
    auto it = j.find(k);
    return it != j.end() && it->is_boolean() ? it->get<bool>() : def;
}
}  // namespace

ServerHello parse_hello(const json& p) {
    ServerHello h;
    h.server_nonce = str(p, "server_nonce");
    h.bridge_version = opt_str(p, "bridge_version");
    if (auto it = p.find("protocol_versions"); it != p.end()) h.protocol_versions = it->get<std::vector<std::string>>();
    h.provider = opt_str(p, "provider");
    h.bridge_release = bridge_release(p);
    return h;
}

ScopeSet parse_scopes(const json& j) {
    auto s = ScopeSet::from_strings(j.get<std::vector<std::string>>());
    // Unknown scope names may come from a newer minor; keep the ones we know.
    if (s) return *s;
    ScopeSet known;
    for (const auto& name : j.get<std::vector<std::string>>())
        if (auto sc = protocol::scope_from_string(name)) known.add(*sc);
    return known;
}

std::vector<Capability> parse_capabilities(const json& j) {
    const json& arr = j.is_object() ? j.at("capabilities") : j;
    std::vector<Capability> out;
    for (const auto& c : arr) {
        if (protocol::needs_unknown_scope(c)) continue;  // PROTOCOL.md 9: this client cannot use it
        auto cap = protocol::capability_from_json(c);
        if (!cap) throw std::runtime_error("malformed capability");
        out.push_back(std::move(*cap));
    }
    return out;
}

LoginInfo parse_login(const json& r) {
    LoginInfo l;
    l.session_expires_in_ms = r.at("session_expires_in_ms").get<std::uint32_t>();
    l.granted_scopes = parse_scopes(r.at("granted_scopes"));
    l.capabilities = parse_capabilities(r.at("capabilities"));
    return l;
}

SystemInfo parse_system_info(const json& j) {
    SystemInfo s;
    s.bridge_version = str(j, "bridge_version");
    s.protocol_version = str(j, "protocol_version");
    s.platform = str(j, "platform");
    if (auto it = j.find("firmware"); it != j.end() && it->is_string()) s.firmware = it->get<std::string>();
    if (auto it = j.find("provider"); it != j.end() && it->is_object())
        s.provider = ProviderInfo{str(*it, "id"), str(*it, "name"), str(*it, "version")};
    s.bridge_release = bridge_release(j);
    return s;
}

SystemStatus parse_system_status(const json& j) {
    return SystemStatus{j.at("uptime_ms").get<std::uint64_t>(), j.at("connections").get<std::uint32_t>(),
                        j.at("lan_enabled").get<bool>()};
}

Health parse_health(const json& j) {
    Health h;
    h.status = str(j, "status");
    for (const auto& c : j.at("checks")) h.checks.push_back({str(c, "id"), str(c, "status"), opt_str(c, "message")});
    return h;
}

Game parse_game(const json& j) {
    Game g{str(j, "title_id"), str(j, "name"), std::nullopt};
    if (auto it = j.find("started_at"); it != j.end() && it->is_string()) g.started_at = it->get<std::string>();
    return g;
}

SessionInfo parse_session(const json& j) {
    return SessionInfo{str(j, "session_id"), opt_str(j, "device_id"), opt_str(j, "client_name"),
                       opt_str(j, "client_kind"), opt_str(j, "started_at"), opt_bool(j, "active", true)};
}

PluginInfo parse_plugin(const json& j) {
    return PluginInfo{str(j, "id"), opt_str(j, "name"), opt_str(j, "version"), opt_bool(j, "enabled"),
                      opt_bool(j, "loaded")};
}

Metric parse_metric(const json& j) {
    Metric m;
    m.id = str(j, "id");
    if (auto it = j.find("value"); it != j.end() && it->is_number()) m.value = it->get<double>();
    m.unit = opt_str(j, "unit");
    m.ts = opt_str(j, "ts");
    m.quality = str(j, "quality");
    m.source = opt_str(j, "source");
    return m;
}

DiskSpace parse_disk_space(const json& j) {
    DiskSpace d;
    d.disk = str(j, "disk");
    d.available = j.at("available").get<bool>();
    if (!d.available) {
        if (d.disk == "internal") throw std::runtime_error("the internal disk is never absent");
        return d;
    }
    const json &free = j.at("free_bytes"), &total = j.at("total_bytes");
    if (!free.is_number_unsigned() || !total.is_number_unsigned()) throw std::runtime_error("malformed disk space");
    d.free_bytes = free.get<std::uint64_t>();
    d.total_bytes = total.get<std::uint64_t>();
    if (*d.free_bytes > *d.total_bytes || *d.total_bytes > std::uint64_t(std::numeric_limits<std::int64_t>::max()))
        throw std::runtime_error("disk space out of range");
    return d;
}

RemotePlayUser parse_remoteplay_user(const json& j) {
    RemotePlayUser u;
    u.user_id = j.at("user_id").get<std::int32_t>();
    u.name = opt_str(j, "name");
    u.foreground = j.at("foreground").get<bool>();
    if (auto it = j.find("account_id"); it != j.end()) {
        u.no_account = it->is_null();
        if (!u.no_account) u.account_id = str(j, "account_id");
        if (u.account_id && !protocol::is_valid_account_id(*u.account_id)) throw std::runtime_error("malformed account id");
    }
    return u;
}

RemotePlayPin parse_remoteplay_pin(const json& j) {
    RemotePlayPin p{str(j, "pin"), j.at("expires_in_s").get<std::uint32_t>()};
    if (!protocol::is_valid_remoteplay_pin(p.pin) || p.expires_in_s < 1 || p.expires_in_s > protocol::kMaxRegisterSeconds)
        throw std::runtime_error("malformed registration PIN");
    return p;
}

Profile parse_profile(const json& j) {
    return Profile{str(j, "id"), opt_str(j, "name"), opt_str(j, "description"), opt_bool(j, "active")};
}

LogEntry parse_log_entry(const json& j) {
    return LogEntry{opt_str(j, "ts"), opt_str(j, "level"), str(j, "message"), opt_str(j, "source")};
}

Notification parse_notification(const json& j) {
    return Notification{str(j, "id"), opt_str(j, "ts"), opt_str(j, "level"), opt_str(j, "title"),
                        opt_str(j, "message"), opt_bool(j, "acknowledged")};
}

DeviceInfo parse_device(const json& j) {
    DeviceInfo d;
    d.device_id = str(j, "device_id");
    d.client_name = opt_str(j, "client_name");
    d.client_kind = opt_str(j, "client_kind");
    if (auto it = j.find("granted_scopes"); it != j.end()) d.granted_scopes = parse_scopes(*it);
    d.paired_at = opt_str(j, "paired_at");
    return d;
}

Job parse_job(const json& j) {
    auto job = protocol::job_from_json(j);
    if (!job) throw std::runtime_error("malformed job");
    return *job;
}

}  // namespace detail

namespace {

template <typename T, typename Parse>
Future<T> typed(Client& c, const char* method, json params, CallOptions opts, Parse parse) {
    auto p = std::make_shared<std::promise<Result<T>>>();
    auto f = p->get_future();
    c.request_async(method, std::move(params), std::move(opts), true, [p, parse, method](Result<json> r) {
        if (!r) return p->set_value(r.error());
        try {
            p->set_value(parse(*r));
        } catch (const std::exception&) {
            p->set_value(make_error(ErrorCode::ProtocolError, std::string("malformed result for ") + method));
        }
    });
    return f;
}

Future<void> typed_void(Client& c, const char* method, json params) {
    return typed<void>(c, method, std::move(params), {}, [](const json&) { return Result<void>(); });
}

json page_params(const PageRequest& p) {
    json j = json::object();
    if (p.cursor) j["cursor"] = *p.cursor;
    if (p.limit) j["limit"] = *p.limit;
    return j;
}

json id_param(const std::string& id) { return json{{"id", id}}; }

}  // namespace

using namespace detail;

Future<SystemInfo> SystemApi::get_info() { return typed<SystemInfo>(c_, "system.getInfo", {}, {}, parse_system_info); }
Future<SystemStatus> SystemApi::get_status() {
    return typed<SystemStatus>(c_, "system.getStatus", {}, {}, parse_system_status);
}
Future<std::vector<Capability>> SystemApi::get_capabilities() {
    return typed<std::vector<Capability>>(c_, "system.getCapabilities", {}, {}, parse_capabilities);
}
Future<Health> SystemApi::get_health() { return typed<Health>(c_, "system.getHealth", {}, {}, parse_health); }

Future<std::optional<Game>> GamesApi::get_active() {
    return typed<std::optional<Game>>(c_, "games.getActive", {}, {}, [](const json& j) -> std::optional<Game> {
        if (j.is_null()) return std::nullopt;
        return parse_game(j);
    });
}
Future<Page<Game>> GamesApi::get_library(PageRequest page) {
    return typed<Page<Game>>(c_, "games.getLibrary", page_params(page), {},
                             [](const json& j) { return parse_page<Game>(j, parse_game); });
}

Future<std::vector<SessionInfo>> SessionsApi::list() {
    return typed<std::vector<SessionInfo>>(c_, "sessions.list", {}, {},
                                           [](const json& j) { return parse_list<SessionInfo>(j, "sessions", parse_session); });
}
Future<SessionInfo> SessionsApi::get_active() {
    return typed<SessionInfo>(c_, "sessions.getActive", {}, {}, parse_session);
}

Future<std::vector<PluginInfo>> PluginsApi::list() {
    return typed<std::vector<PluginInfo>>(c_, "plugins.list", {}, {},
                                          [](const json& j) { return parse_list<PluginInfo>(j, "plugins", parse_plugin); });
}
Future<PluginInfo> PluginsApi::get_info(const std::string& id) {
    return typed<PluginInfo>(c_, "plugins.getInfo", id_param(id), {}, parse_plugin);
}
Future<Health> PluginsApi::get_health(const std::string& id) {
    return typed<Health>(c_, "plugins.getHealth", id_param(id), {}, parse_health);
}
Future<Job> PluginsApi::set_enabled(const std::string& id, bool enabled, CallOptions opts) {
    return typed<Job>(c_, "plugins.setEnabled", json{{"id", id}, {"enabled", enabled}}, std::move(opts), parse_job);
}

Future<std::vector<Metric>> TelemetryApi::get_metrics() {
    return typed<std::vector<Metric>>(c_, "telemetry.getMetrics", {}, {},
                                      [](const json& j) { return parse_list<Metric>(j, "metrics", parse_metric); });
}

Future<DiskSpace> StorageApi::get_space(const std::string& disk) {
    if (!protocol::is_valid_disk_name(disk)) {
        std::promise<Result<DiskSpace>> refused;
        refused.set_value(make_error(ErrorCode::InvalidRequest, "unknown disk name"));
        return refused.get_future();
    }
    return typed<DiskSpace>(c_, "storage.getSpace", json{{"disk", disk}}, {}, [disk](const json& j) {
        auto d = parse_disk_space(j);
        if (d.disk != disk) throw std::runtime_error("answer for another disk");
        return d;
    });
}

Future<std::vector<RemotePlayUser>> RemotePlayApi::users() {
    return typed<std::vector<RemotePlayUser>>(
        c_, "remoteplay.users", {}, {},
        [](const json& j) { return parse_list<RemotePlayUser>(j, "users", parse_remoteplay_user); });
}
Future<RemotePlayPin> RemotePlayApi::register_begin() {
    return typed<RemotePlayPin>(c_, "remoteplay.register.begin", {}, {}, parse_remoteplay_pin);
}
Future<std::optional<bool>> RemotePlayApi::register_end() {
    return typed<std::optional<bool>>(c_, "remoteplay.register.end", {}, {}, [](const json& j) -> std::optional<bool> {
        const json& r = j.at("registered");
        if (r.is_null()) return std::nullopt;
        return r.get<bool>();
    });
}

Future<std::vector<Profile>> ProfilesApi::list() {
    return typed<std::vector<Profile>>(c_, "profiles.list", {}, {},
                                       [](const json& j) { return parse_list<Profile>(j, "profiles", parse_profile); });
}
Future<Profile> ProfilesApi::get(const std::string& id) {
    return typed<Profile>(c_, "profiles.get", id_param(id), {}, parse_profile);
}
Future<void> ProfilesApi::apply(const std::string& id) { return typed_void(c_, "profiles.apply", id_param(id)); }
Future<void> ProfilesApi::reset() { return typed_void(c_, "profiles.reset", json::object()); }

Future<Health> DiagnosticsApi::get_health() {
    return typed<Health>(c_, "diagnostics.getHealth", {}, {}, parse_health);
}
Future<Page<LogEntry>> DiagnosticsApi::get_logs(PageRequest page, std::optional<std::string> level) {
    json params = page_params(page);
    if (level) params["level"] = *level;
    return typed<Page<LogEntry>>(c_, "diagnostics.getLogs", std::move(params), {},
                                 [](const json& j) { return parse_page<LogEntry>(j, parse_log_entry); });
}
Future<Job> DiagnosticsApi::get_report(CallOptions opts) {
    return typed<Job>(c_, "diagnostics.getReport", {}, std::move(opts), parse_job);
}

Future<std::vector<Notification>> NotificationsApi::list() {
    return typed<std::vector<Notification>>(
        c_, "notifications.list", {}, {},
        [](const json& j) { return parse_list<Notification>(j, "notifications", parse_notification); });
}
Future<void> NotificationsApi::acknowledge(const std::string& id) {
    return typed_void(c_, "notifications.acknowledge", id_param(id));
}

Future<Job> JobsApi::get(const std::string& job_id) {
    return typed<Job>(c_, "jobs.get", json{{"job_id", job_id}}, {}, parse_job);
}
Future<std::vector<Job>> JobsApi::list() {
    return typed<std::vector<Job>>(c_, "jobs.list", {}, {},
                                   [](const json& j) { return parse_list<Job>(j, "jobs", parse_job); });
}
Future<Job> JobsApi::cancel(const std::string& job_id) {
    return typed<Job>(c_, "jobs.cancel", json{{"job_id", job_id}}, {}, parse_job);
}

Future<std::vector<DeviceInfo>> DevicesApi::list() {
    return typed<std::vector<DeviceInfo>>(c_, "auth.devices.list", {}, {},
                                          [](const json& j) { return parse_list<DeviceInfo>(j, "devices", parse_device); });
}
Future<void> DevicesApi::revoke(const std::string& device_id) {
    return typed_void(c_, "auth.devices.revoke", json{{"device_id", device_id}});
}

}  // namespace nova
