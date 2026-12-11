// SPDX-License-Identifier: Apache-2.0
// Pairing/login proofs, session key derivation and per-message MAC (§4.2, §4.3).
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "nova/protocol/crypto.hpp"
#include "nova/protocol/envelope.hpp"

namespace nova::protocol {

// hex(HMAC-SHA256(key=code_ascii, "nova-pair|" + pairing_id + "|" + client_nonce))
std::string pairing_proof(std::string_view code, std::string_view pairing_id, std::string_view client_nonce);

// hex(HMAC-SHA256(secret_bytes, "nova-login|" + server_nonce + "|" + client_nonce)).
// `device_secret_hex` must be 64 hex chars; nullopt otherwise.
std::optional<std::string> login_proof(std::string_view device_secret_hex, std::string_view server_nonce,
                                       std::string_view client_nonce);

// HMAC-SHA256(secret_bytes, "nova-session|" + server_nonce + "|" + client_nonce), raw 32 bytes.
std::optional<Digest256> derive_session_key(std::string_view device_secret_hex, std::string_view server_nonce,
                                            std::string_view client_nonce);

inline constexpr std::string_view kEmptyMacPlaceholder = R"("mac":"")";

// PROTOCOL.md 4.3: `mac` is the last member of the request object, so the
// text ends with `"mac":"<64 hex>"}`; the MAC input is that text with the hex
// removed (ending `"mac":""}`). Nested "mac" keys inside params do not matter.

// Input: serialized request ending with `"mac":""}`. Output: the same text with
// the hex filled in. nullopt if the text does not end that way.
std::optional<std::string> compute_mac(const Digest256& session_key, std::string_view text_with_empty_mac);

// Server side, on the raw received text: the text must end with
// `"mac":"<64 lowercase hex>"}` and that hex must equal `parsed_mac` (the
// decoded top-level value); recomputes over the text with the hex removed and
// compares in constant time.
bool verify_mac(const Digest256& session_key, std::string_view raw_text, std::string_view parsed_mac);

// Sets req.seq, encodes with "mac" last and signs. Returns the wire text.
std::string sign_request(Request req, std::uint64_t seq, const Digest256& session_key);

// 32 lowercase hex chars (16 random bytes).
std::string generate_nonce();
// 64 lowercase hex chars (32 random bytes).
std::string generate_device_secret();
// 6 ASCII digits, uniformly distributed.
std::string generate_pairing_code();

}  // namespace nova::protocol
