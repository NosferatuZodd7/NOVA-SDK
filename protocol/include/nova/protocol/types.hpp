// SPDX-License-Identifier: Apache-2.0
// Capability manifest entries (§5) and jobs (§7).
#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "nova/protocol/errors.hpp"
#include "nova/protocol/scopes.hpp"

namespace nova::protocol {

struct Capability {
    std::string id;
    bool supported = false;
    bool available = false;
    std::optional<Scope> permission_required;  // null on the wire when absent
    bool granted = false;
    std::string provider;
    std::vector<std::string> platforms;
    std::vector<std::string> limitations;
    std::string version = "1.0";
    bool deprecated = false;  // optional on the wire, omitted when false

    // Usable by this session right now.
    bool usable() const { return supported && available && granted; }
};

nlohmann::json to_json(const Capability& c);
std::optional<Capability> capability_from_json(const nlohmann::json& j);
// A capability that is well formed but for a permission_required from a newer minor: a client skips it (PROTOCOL.md §9).
bool needs_unknown_scope(const nlohmann::json& j);

enum class JobState { Queued, Running, Completed, Failed, Cancelled };
std::string_view to_string(JobState s);
std::optional<JobState> job_state_from_string(std::string_view s);
inline bool is_terminal(JobState s) {
    return s == JobState::Completed || s == JobState::Failed || s == JobState::Cancelled;
}

struct Job {
    std::string job_id;
    std::string kind;
    JobState state = JobState::Queued;
    double progress = 0.0;  // 0..1
    std::string phase;
    std::string created_at;
    std::string updated_at;
    std::optional<nlohmann::json> result;
    std::optional<ErrorInfo> error;
};

nlohmann::json to_json(const Job& j);
std::optional<Job> job_from_json(const nlohmann::json& j);

// Event name for a job state transition: job.started, job.progress, ...
std::string_view job_event_name(JobState s, bool progress_update);

}  // namespace nova::protocol
