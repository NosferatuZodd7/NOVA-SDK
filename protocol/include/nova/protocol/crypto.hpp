// SPDX-License-Identifier: Apache-2.0
// Small, dependency-free crypto and encoding primitives used by the NOVA
// protocol: SHA-1 (WebSocket handshake only), SHA-256, HMAC-SHA256, hex and
// base64. Plain C++17, no OS calls except the default random source.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nova::protocol {

using Bytes = std::vector<std::uint8_t>;
using Digest256 = std::array<std::uint8_t, 32>;
using Digest160 = std::array<std::uint8_t, 20>;

class Sha256 {
public:
    Sha256();
    void update(const void* data, std::size_t len);
    void update(std::string_view s) { update(s.data(), s.size()); }
    Digest256 finish();

private:
    void block(const std::uint8_t* p);
    std::uint32_t h_[8];
    std::uint8_t buf_[64];
    std::size_t buf_len_ = 0;
    std::uint64_t total_ = 0;
};

Digest256 sha256(const void* data, std::size_t len);
inline Digest256 sha256(std::string_view s) { return sha256(s.data(), s.size()); }

// SHA-1 is only used for Sec-WebSocket-Accept (RFC 6455). Do not use it for security.
Digest160 sha1(const void* data, std::size_t len);
inline Digest160 sha1(std::string_view s) { return sha1(s.data(), s.size()); }

Digest256 hmac_sha256(const void* key, std::size_t key_len, const void* msg, std::size_t msg_len);
inline Digest256 hmac_sha256(const Bytes& key, std::string_view msg) {
    return hmac_sha256(key.data(), key.size(), msg.data(), msg.size());
}
inline Digest256 hmac_sha256(const Digest256& key, std::string_view msg) {
    return hmac_sha256(key.data(), key.size(), msg.data(), msg.size());
}

// Lowercase hex.
std::string to_hex(const void* data, std::size_t len);
template <std::size_t N>
std::string to_hex(const std::array<std::uint8_t, N>& a) { return to_hex(a.data(), a.size()); }
inline std::string to_hex(const Bytes& b) { return to_hex(b.data(), b.size()); }
// Accepts upper or lower case; nullopt on odd length or non-hex characters.
std::optional<Bytes> from_hex(std::string_view hex);
// True when `s` is exactly `len` lowercase hex characters.
bool is_lower_hex(std::string_view s, std::size_t len);

std::string base64_encode(const void* data, std::size_t len);
std::optional<Bytes> base64_decode(std::string_view s);

// Constant-time comparison (length is not secret).
bool constant_time_equal(std::string_view a, std::string_view b);

// Cryptographically secure random bytes. The default uses getrandom() or
// /dev/urandom on POSIX hosts and BCryptGenRandom() on Windows; console ports
// install their own source.
using RandomSource = std::function<bool(void* out, std::size_t len)>;
void set_random_source(RandomSource source);  // empty function restores the default
bool random_bytes(void* out, std::size_t len);  // false if the source failed
// Throws std::runtime_error if the random source fails.
std::string random_hex(std::size_t num_bytes);

}  // namespace nova::protocol
