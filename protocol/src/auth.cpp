// SPDX-License-Identifier: MIT
#include "nova/protocol/auth.hpp"

#include <stdexcept>

namespace nova::protocol {

namespace {

std::optional<Digest256> hmac_with_secret(std::string_view device_secret_hex, const std::string& msg) {
    if (device_secret_hex.size() != 64) return std::nullopt;
    auto key = from_hex(device_secret_hex);
    if (!key) return std::nullopt;
    return hmac_sha256(*key, msg);
}

}  // namespace

std::string pairing_proof(std::string_view code, std::string_view pairing_id, std::string_view client_nonce) {
    std::string msg = "nova-pair|";
    msg.append(pairing_id).append("|").append(client_nonce);
    return to_hex(hmac_sha256(code.data(), code.size(), msg.data(), msg.size()));
}

std::optional<std::string> login_proof(std::string_view device_secret_hex, std::string_view server_nonce,
                                       std::string_view client_nonce) {
    std::string msg = "nova-login|";
    msg.append(server_nonce).append("|").append(client_nonce);
    auto d = hmac_with_secret(device_secret_hex, msg);
    if (!d) return std::nullopt;
    return to_hex(*d);
}

std::optional<Digest256> derive_session_key(std::string_view device_secret_hex, std::string_view server_nonce,
                                            std::string_view client_nonce) {
    std::string msg = "nova-session|";
    msg.append(server_nonce).append("|").append(client_nonce);
    return hmac_with_secret(device_secret_hex, msg);
}

std::optional<std::string> compute_mac(const Digest256& session_key, std::string_view text) {
    auto pos = text.find(kEmptyMacPlaceholder);
    if (pos == std::string_view::npos) return std::nullopt;
    std::string mac = to_hex(hmac_sha256(session_key, text));
    std::string out;
    out.reserve(text.size() + 64);
    out.append(text.substr(0, pos + kEmptyMacPlaceholder.size() - 1));  // up to and including the opening quote
    out.append(mac);
    out.append(text.substr(pos + kEmptyMacPlaceholder.size() - 1));
    return out;
}

bool verify_mac(const Digest256& session_key, std::string_view raw, std::string_view parsed_mac) {
    constexpr std::string_view prefix = R"("mac":")";
    // Find the first `"mac":"<64 hex>"`.
    std::size_t pos = 0;
    while ((pos = raw.find(prefix, pos)) != std::string_view::npos) {
        std::size_t hex_start = pos + prefix.size();
        if (hex_start + 65 <= raw.size() && raw[hex_start + 64] == '"' &&
            is_lower_hex(raw.substr(hex_start, 64), 64))
            break;
        pos = hex_start;
    }
    if (pos == std::string_view::npos) return false;
    std::size_t hex_start = pos + prefix.size();
    std::string_view found = raw.substr(hex_start, 64);
    if (found != parsed_mac) return false;
    std::string text;
    text.reserve(raw.size());
    text.append(raw.substr(0, hex_start));
    text.append(raw.substr(hex_start + 64));
    std::string expected = to_hex(hmac_sha256(session_key, text));
    return constant_time_equal(expected, found);
}

std::string sign_request(Request req, std::uint64_t seq, const Digest256& session_key) {
    req.seq = seq;
    req.mac = std::string();
    auto signed_text = compute_mac(session_key, encode(req));
    if (!signed_text) throw std::logic_error("nova: encoder did not emit mac placeholder");
    return *signed_text;
}

std::string generate_nonce() { return random_hex(16); }
std::string generate_device_secret() { return random_hex(32); }

std::string generate_pairing_code() {
    // Rejection sampling for a uniform value in [0, 1'000'000).
    for (;;) {
        std::uint32_t v;
        if (!random_bytes(&v, sizeof v)) throw std::runtime_error("nova: random source failed");
        constexpr std::uint32_t limit = 4294000000u;  // multiple of 1'000'000
        if (v >= limit) continue;
        std::string code = std::to_string(v % 1000000);
        return std::string(6 - code.size(), '0') + code;
    }
}

}  // namespace nova::protocol
