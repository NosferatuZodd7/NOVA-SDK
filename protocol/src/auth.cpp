// SPDX-License-Identifier: Apache-2.0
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

namespace {
constexpr std::string_view kMacTail = R"("mac":"")";  // + "}" closes the request object
bool ends_with(std::string_view s, std::string_view tail) {
    return s.size() >= tail.size() && s.substr(s.size() - tail.size()) == tail;
}
}  // namespace

std::optional<std::string> compute_mac(const Digest256& session_key, std::string_view text) {
    if (!ends_with(text, std::string(kMacTail) + "}")) return std::nullopt;
    std::string out(text.substr(0, text.size() - 2));  // up to and including the opening quote of the value
    out.append(to_hex(hmac_sha256(session_key, text)));
    out.append("\"}");
    return out;
}

bool verify_mac(const Digest256& session_key, std::string_view raw, std::string_view parsed_mac) {
    // raw = <prefix>"mac":"<64 hex>"}
    constexpr std::size_t kTail = 64 + 2;  // hex, closing quote, closing brace
    if (raw.size() < kMacTail.size() + kTail || raw.substr(raw.size() - 2) != "\"}") return false;
    std::size_t hex_start = raw.size() - kTail;
    if (raw.substr(hex_start - (kMacTail.size() - 1), kMacTail.size() - 1) != R"("mac":")") return false;
    std::string_view found = raw.substr(hex_start, 64);
    if (!is_lower_hex(found, 64) || found != parsed_mac) return false;
    std::string text(raw.substr(0, hex_start));
    text.append("\"}");
    return constant_time_equal(to_hex(hmac_sha256(session_key, text)), found);
}

std::string sign_request(Request req, std::uint64_t seq, const Digest256& session_key) {
    req.seq = seq;
    req.mac = std::string();
    auto signed_text = compute_mac(session_key, encode(req));  // encode() puts "mac" last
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
