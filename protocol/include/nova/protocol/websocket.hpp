// SPDX-License-Identifier: Apache-2.0
// Socket-free RFC 6455 codec: frame encoding/decoding (with fragmentation,
// masking and control frames) and the HTTP/1.1 upgrade handshake. Usable by
// clients and servers; feed it bytes, get messages and bytes back.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>

#include "nova/protocol/version.hpp"

namespace nova::protocol::ws {

enum class Opcode : std::uint8_t { Continuation = 0x0, Text = 0x1, Binary = 0x2, Close = 0x8, Ping = 0x9, Pong = 0xA };
// Local endpoint role. Clients mask what they send; servers require masked input.
enum class Role { Client, Server };

namespace close_code {
inline constexpr std::uint16_t Normal = 1000;
inline constexpr std::uint16_t GoingAway = 1001;
inline constexpr std::uint16_t ProtocolError = 1002;
inline constexpr std::uint16_t UnsupportedData = 1003;
inline constexpr std::uint16_t InvalidPayload = 1007;
inline constexpr std::uint16_t PolicyViolation = 1008;
inline constexpr std::uint16_t MessageTooBig = 1009;
inline constexpr std::uint16_t InternalError = 1011;
}  // namespace close_code

inline constexpr std::size_t kMaxHandshakeBytes = 8192;

using MaskKey = std::array<std::uint8_t, 4>;

// One frame. `mask` set -> payload is masked (client -> server direction).
std::string encode_frame(Opcode op, std::string_view payload, bool fin = true,
                         std::optional<MaskKey> mask = std::nullopt);
// Complete single-frame message for `sender`; clients get a fresh random mask.
std::string encode_message(Role sender, Opcode op, std::string_view payload);
std::string encode_close(Role sender, std::uint16_t code, std::string_view reason = {});

bool is_valid_utf8(std::string_view s);

struct Message {
    Opcode opcode = Opcode::Text;  // Text, Binary, Close, Ping or Pong (never Continuation)
    std::string payload;           // reassembled and unmasked
    std::uint16_t close_code = 0;  // for Close; 1005 (no status) if the payload was empty
    std::string close_reason;
};

class Decoder {
public:
    enum class Status { NeedMore, Message, Error };

    explicit Decoder(Role local_role, std::size_t max_message_bytes = kMaxMessageBytes)
        : role_(local_role), max_(max_message_bytes) {}

    void feed(const void* data, std::size_t len);
    void feed(std::string_view s) { feed(s.data(), s.size()); }
    // Extracts the next complete message (control frames are returned as soon
    // as they arrive, even in the middle of a fragmented message).
    Status next(Message& out);

    // After Status::Error: close code to send (1002, 1007, 1009) and a reason.
    std::uint16_t error_code() const { return error_code_; }
    const std::string& error_reason() const { return error_reason_; }

private:
    Status fail(std::uint16_t code, std::string reason);

    Role role_;
    std::size_t max_;
    std::string buf_;
    std::size_t pos_ = 0;
    bool in_fragment_ = false;
    Opcode frag_op_ = Opcode::Text;
    std::string frag_;
    bool failed_ = false;
    std::uint16_t error_code_ = 0;
    std::string error_reason_;
};

// ---- HTTP upgrade handshake ----

enum class ParseStatus { Incomplete, Ok, Invalid };

// Base64 of 16 random bytes.
std::string make_client_key();
// base64(SHA-1(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")).
std::string compute_accept(std::string_view client_key);

std::string make_upgrade_request(std::string_view host, std::uint16_t port, std::string_view path,
                                 std::string_view client_key);

struct UpgradeRequest {
    std::string method;
    std::string path;
    std::string key;
    std::map<std::string, std::string> headers;  // lower-case names
};
// `consumed` = bytes up to and including the blank line. On Invalid, `error`
// says why and the caller should answer with make_http_error(400, ...).
ParseStatus parse_upgrade_request(std::string_view buf, UpgradeRequest& out, std::size_t& consumed,
                                  std::string& error);
std::string make_upgrade_response(std::string_view client_key);
std::string make_http_error(int status, std::string_view reason);

// Client side: validates "101" + Upgrade/Connection + Sec-WebSocket-Accept.
ParseStatus parse_upgrade_response(std::string_view buf, std::string_view client_key, std::size_t& consumed,
                                   std::string& error);

}  // namespace nova::protocol::ws
