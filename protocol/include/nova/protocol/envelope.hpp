// SPDX-License-Identifier: Apache-2.0
// Message envelopes (PROTOCOL.md §2) with strict decoding.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>

#include <nlohmann/json.hpp>

#include "nova/protocol/errors.hpp"
#include "nova/protocol/version.hpp"

namespace nova::protocol {

struct Limits {
    std::size_t max_message_bytes = kMaxMessageBytes;
    std::size_t max_depth = 32;  // JSON nesting depth
};

struct Request {
    std::string id;
    std::string method;
    nlohmann::json params = nlohmann::json::object();
    std::optional<std::uint32_t> deadline_ms;
    std::optional<std::uint64_t> seq;
    std::optional<std::string> mac;
    std::optional<std::string> idempotency_key;
};

struct Response {
    std::optional<std::string> id;  // nullopt -> "id":null
    bool ok = true;
    nlohmann::json result;           // when ok
    ErrorInfo error;                 // when !ok

    static Response success(std::string id, nlohmann::json result) {
        Response r; r.id = std::move(id); r.ok = true; r.result = std::move(result); return r;
    }
    static Response failure(std::optional<std::string> id, ErrorInfo e) {
        Response r; r.id = std::move(id); r.ok = false; r.error = std::move(e); return r;
    }
};

struct Event {
    std::string event;
    std::string event_id;
    std::string schema = std::string(kEventSchemaVersion);
    std::string ts;
    std::uint64_t seq = 0;
    std::string source = "nova";
    std::optional<std::string> correlation_id;
    nlohmann::json payload = nlohmann::json::object();
};

// Encoders produce compact JSON with sorted keys, except that a request's "mac"
// is always the last member (PROTOCOL.md §4.3).
nlohmann::json to_json(const Request& r);
nlohmann::json to_json(const Response& r);
nlohmann::json to_json(const Event& e);
std::string encode(const Request& r);
std::string encode(const Response& r);
std::string encode(const Event& e);

template <typename T>
struct Decoded {
    std::optional<T> value;
    ErrorInfo error;                 // valid when !value
    std::optional<std::string> id;   // request id if it could be recovered (for error replies)
    explicit operator bool() const { return value.has_value(); }
};

// Parse JSON text with size and depth limits. Errors: PAYLOAD_TOO_LARGE, INVALID_REQUEST.
Decoded<nlohmann::json> parse_json(std::string_view text, const Limits& limits = {});

// Server side: strict request validation. Unknown top-level fields are ignored (§9).
Decoded<Request> decode_request(std::string_view text, const Limits& limits = {});
Decoded<Request> request_from_json(const nlohmann::json& j);

// Client side: a message from the server is either a response or an event.
using ServerMessage = std::variant<Response, Event>;
Decoded<ServerMessage> decode_server_message(std::string_view text, const Limits& limits = {});
Decoded<Response> response_from_json(const nlohmann::json& j);
Decoded<Event> event_from_json(const nlohmann::json& j);

// Envelope field validators (shared with the client and the server).
bool is_valid_request_id(std::string_view id);
bool is_valid_method_name(std::string_view m);
bool is_valid_event_name(std::string_view e);
// Returns the major version for "major.minor", nullopt if malformed.
std::optional<int> parse_version_major(std::string_view v);

// String lengths in the protocol count Unicode code points (PROTOCOL.md §2). Input is valid UTF-8.
std::size_t utf8_length(std::string_view s);
// client_name and other peer-chosen text, made safe to display or log (PROTOCOL.md §4.2): C0/C1
// controls, DEL and bidirectional formatting characters removed. Input is valid UTF-8.
std::string display_safe(std::string_view s);
// Draft 1.2 (PROTOCOL.md §10.1): a path relative to a files root. Empty means the root itself;
// otherwise at most 1024 code points of segments joined by single '/', none empty, "." or "..", none
// over 255 bytes, no backslash and no character display_safe() removes. Input is valid UTF-8.
bool is_valid_files_path(std::string_view p);
// Draft 1.2 (PROTOCOL.md §10.3): what console.notify shows, "NOVA (<client_name>): <text>". Both parts go
// through display_safe() and the text loses leading and trailing spaces. nullopt when `text` is not valid UTF-8,
// is over kMaxNoticeLength code points before cleaning, leaves nothing displayable, or looks private once
// cleaned: redact_evidence() would change it, or it has a run of exactly six digits (a pairing code). A name that
// looks private in the same way, or leaves nothing displayable, is left out ("NOVA: <text>"), never a refusal.
constexpr std::size_t kMaxNoticeLength = 120;
// The provider's limits on console.notify, counted over any kNoticeWindowMs.
constexpr std::size_t kMaxNoticesPerDevice = 3;
constexpr std::size_t kMaxNoticesPerConsole = 6;
constexpr std::int64_t kNoticeWindowMs = 60'000;
// The provider's limits on pairing codes shown on its screen (PROTOCOL.md §10.7), over any kScreenCodeWindowMs.
constexpr std::size_t kMaxScreenCodesPerAddress = 3;
constexpr std::size_t kMaxScreenCodesPerConsole = 6;
constexpr std::int64_t kScreenCodeWindowMs = 60'000;
std::optional<std::string> notice_text(std::string_view client_name, std::string_view text);
// Draft 1.2 (PROTOCOL.md §10.5): a discovery value made safe to leave the console. display_safe(), then
// "user@host" (<account>), MAC, IPv4 and IPv6 addresses, absolute paths, hex runs of 16+ and words of 10+
// letters and digits that mix both are replaced by a <tag>, then the result is cut to kMaxEvidenceLength
// code points. nullopt (withheld) when `raw` is not valid UTF-8 or is over kMaxEvidenceInput code points.
// protocol/testvectors/redact-v1.json has the cases (applying it again changes none of them).
constexpr std::size_t kMaxEvidenceInput = 1024;
constexpr std::size_t kMaxEvidenceLength = 256;
std::optional<std::string> redact_evidence(std::string_view raw);
// Draft 1.2 (PROTOCOL.md §10.2): a relayed kernel-log line under redaction v1; "<withheld>" where
// redact_evidence() withholds it (not valid UTF-8, or over kMaxEvidenceInput code points).
std::string redact_log_line(std::string_view raw);
// Draft 1.2 (PROTOCOL.md §10.5): the keys of discovery.probe, in order, with their value type
// ("string", "integer", "number" or "boolean"), and the only accepted form of "title.id".
struct DiscoveryKey {
    std::string_view key, type;
};
constexpr DiscoveryKey kDiscoveryKeys[] = {
    {"firmware", "string"},          {"sysctl.kern.ostype", "string"}, {"sysctl.kern.osrelease", "string"},
    {"sysctl.kern.osreldate", "integer"}, {"sysctl.kern.version", "string"}, {"sysctl.hw.model", "string"},
    {"sysctl.hw.machine", "string"}, {"sysctl.hw.ncpu", "integer"},   {"sysctl.hw.physmem", "integer"},
    {"sysctl.hw.pagesize", "integer"}, {"temperature.cpu", "number"},  {"temperature.soc", "number"},
    {"title.running", "boolean"},    {"title.id", "string"},
};
bool is_valid_title_id(std::string_view id);  // ^[A-Z]{4}[0-9]{5}$
// Draft 1.2 (PROTOCOL.md §10.6): the only disks storage.getSpace knows.
constexpr std::string_view kDiskNames[] = {"internal", "external", "usb0", "usb1", "usb2",
                                           "usb3",     "usb4",     "usb5", "usb6", "usb7"};
bool is_valid_disk_name(std::string_view name);
// Draft 1.2 (PROTOCOL.md §10.8). An account id as a Remote Play client sends it: base64 of its 8 little-endian bytes.
// 0 is "no account" and has no such form: nullopt, and is_valid_account_id() refuses it.
std::optional<std::string> encode_account_id(std::uint64_t id);
bool is_valid_account_id(std::string_view base64);
bool is_valid_remoteplay_pin(std::string_view pin);  // ^[0-9]{8}$
// The longest a PIN lives, and the provider's limits on remoteplay.register.begin, over any kRegisterWindowMs.
constexpr std::int64_t kMaxRegisterSeconds = 300;
constexpr std::size_t kMaxRegistersPerDevice = 3;
constexpr std::size_t kMaxRegistersPerConsole = 6;
constexpr std::int64_t kRegisterWindowMs = 60'000;

}  // namespace nova::protocol
