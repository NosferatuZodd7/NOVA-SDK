// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace nova::protocol {

// Stable error codes (PROTOCOL.md §3). Numeric values are part of the C ABI
// (nova_status_t) and never change; new codes get new numbers.
enum class ErrorCode : int {
    InvalidRequest = 1,
    UnsupportedVersion = 2,
    MethodNotFound = 3,
    Unauthenticated = 4,
    PermissionDenied = 5,
    CapabilityUnsupported = 6,
    CapabilityUnavailable = 7,
    NotFound = 8,
    Conflict = 9,
    RateLimited = 10,
    PayloadTooLarge = 11,
    DeadlineExceeded = 12,
    BackendError = 13,
    Internal = 14,
    ReplayDetected = 15,
    SessionExpired = 16,
    // SDK-local codes: produced by the client library, never sent on the wire.
    TransportError = 100,  // could not connect, or connection lost
    Cancelled = 101,       // request abandoned because the client disconnected
    ProtocolError = 102,   // peer sent something that violates the protocol
    Unknown = 103,         // wire code this SDK version does not know (newer minor)
};

// "INVALID_REQUEST" etc. SDK-local codes map to "TRANSPORT_ERROR", "CANCELLED",
// "PROTOCOL_ERROR", "UNKNOWN".
std::string_view to_string(ErrorCode code);
// Wire codes only; nullopt for unknown strings and for SDK-local names.
std::optional<ErrorCode> error_code_from_string(std::string_view s);
bool is_wire_code(ErrorCode code);
// Default `retryable` value from the §3 table.
bool default_retryable(ErrorCode code);

struct ErrorInfo {
    ErrorCode code = ErrorCode::Internal;
    std::string message;
    bool retryable = false;
    nlohmann::json details = nlohmann::json::object();

    static ErrorInfo make(ErrorCode code, std::string message,
                          nlohmann::json details = nlohmann::json::object()) {
        return ErrorInfo{code, std::move(message), default_retryable(code), std::move(details)};
    }
};

nlohmann::json to_json(const ErrorInfo& e);
// Unknown codes decode as ErrorCode::Unknown (forward compatible). Returns
// nullopt if the object is structurally invalid.
std::optional<ErrorInfo> error_info_from_json(const nlohmann::json& j);

}  // namespace nova::protocol
