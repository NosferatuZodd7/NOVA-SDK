// SPDX-License-Identifier: Apache-2.0
// Internal: JSON -> typed result parsers. They throw on missing/mistyped
// required fields; callers turn that into PROTOCOL_ERROR. Unknown fields are ignored.
#pragma once

#include <nlohmann/json.hpp>

#include "nova/types.hpp"

namespace nova::detail {

ServerHello parse_hello(const nlohmann::json& payload);
LoginInfo parse_login(const nlohmann::json& result);
std::vector<Capability> parse_capabilities(const nlohmann::json& j);  // array or {capabilities:[...]}
ScopeSet parse_scopes(const nlohmann::json& j);
SystemInfo parse_system_info(const nlohmann::json& j);
SystemStatus parse_system_status(const nlohmann::json& j);
Health parse_health(const nlohmann::json& j);
Game parse_game(const nlohmann::json& j);
SessionInfo parse_session(const nlohmann::json& j);
PluginInfo parse_plugin(const nlohmann::json& j);
Metric parse_metric(const nlohmann::json& j);
Profile parse_profile(const nlohmann::json& j);
LogEntry parse_log_entry(const nlohmann::json& j);
Notification parse_notification(const nlohmann::json& j);
DiskSpace parse_disk_space(const nlohmann::json& j);
RemotePlayUser parse_remoteplay_user(const nlohmann::json& j);
RemotePlayPin parse_remoteplay_pin(const nlohmann::json& j);
DeviceInfo parse_device(const nlohmann::json& j);
Job parse_job(const nlohmann::json& j);

template <typename T, typename F>
std::vector<T> parse_list(const nlohmann::json& j, const char* key, F f) {
    std::vector<T> out;
    for (const auto& item : j.at(key)) out.push_back(f(item));
    return out;
}

template <typename T, typename F>
Page<T> parse_page(const nlohmann::json& j, F f) {
    Page<T> p;
    p.items = parse_list<T>(j, "items", f);
    auto it = j.find("next_cursor");
    if (it != j.end() && it->is_string()) p.next_cursor = it->get<std::string>();
    return p;
}

}  // namespace nova::detail
