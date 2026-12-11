// SPDX-License-Identifier: Apache-2.0
// Method table from PROTOCOL.md §6, shared by clients and servers.
#pragma once

#include <optional>
#include <string_view>
#include <vector>

#include "nova/protocol/scopes.hpp"

namespace nova::protocol {

struct MethodInfo {
    std::string_view name;
    std::optional<Scope> scope;      // nullopt: no scope (auth methods)
    std::string_view capability;     // empty: not capability gated
    bool allowed_before_login;       // §4.3 pre-login whitelist
    bool returns_job;
};

const std::vector<MethodInfo>& all_methods();
const MethodInfo* find_method(std::string_view name);

// Events defined in §8 (job.* expanded).
const std::vector<std::string_view>& all_event_names();

// Event pattern match: exact name, "*" or "prefix.*" (matches "prefix.x" and deeper).
bool event_pattern_matches(std::string_view pattern, std::string_view event_name);
bool is_valid_event_pattern(std::string_view pattern);

}  // namespace nova::protocol
