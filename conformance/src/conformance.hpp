// SPDX-License-Identifier: Apache-2.0
// nova-conformance: black-box checks of a Bridge against docs/PROTOCOL.md.
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace nova::conformance {

enum class Status { Pass, Fail, Skip };
const char* to_string(Status s);

struct CheckResult {
    std::string id;
    Status status;
    std::string detail;
};

struct Options {
    std::string host = "127.0.0.1";
    std::uint16_t port = 7710;
    std::string path = "/nova/v1";
    // Called after auth.pair.begin; returns the 6-digit code shown on the
    // console, or nullopt (pairing-dependent checks are then skipped).
    std::function<std::optional<std::string>()> get_pairing_code;
    bool limits = false;  // slow/disruptive limit checks
    bool revoke_self = false;  // also request ADMIN_OPERATIONS and revoke the test device at the end
    std::chrono::milliseconds timeout{5000};       // per request
    std::chrono::milliseconds job_timeout{30000};  // job to reach a terminal state
    std::function<void(const CheckResult&)> on_result;  // progress callback
};

std::vector<CheckResult> run(const Options& options);

// Parses ws://host[:port][/path]. Returns an error message or empty on success.
std::string parse_url(const std::string& url, Options& out);

}  // namespace nova::conformance
