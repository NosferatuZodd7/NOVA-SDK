// SPDX-License-Identifier: Apache-2.0
// Straightforward implementations of FIPS 180-4 SHA-1/SHA-256 and RFC 2104 HMAC.
#include "nova/protocol/crypto.hpp"

#include <algorithm>
#include <cstring>
#include <mutex>
#include <stdexcept>

#if defined(__unix__) || defined(__APPLE__)
#include <fcntl.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#elif defined(_WIN32)
#include <climits>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#endif

namespace nova::protocol {
namespace {

inline std::uint32_t rotr(std::uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
inline std::uint32_t rotl(std::uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
inline std::uint32_t load_be32(const std::uint8_t* p) {
    return (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) | (std::uint32_t(p[2]) << 8) | p[3];
}
inline void store_be32(std::uint8_t* p, std::uint32_t v) {
    p[0] = std::uint8_t(v >> 24); p[1] = std::uint8_t(v >> 16); p[2] = std::uint8_t(v >> 8); p[3] = std::uint8_t(v);
}

constexpr std::uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

// Shared Merkle-Damgard padding for SHA-1 / SHA-256 (64-byte blocks, big-endian length).
template <typename BlockFn>
void md_finish(std::uint8_t* buf, std::size_t& buf_len, std::uint64_t total, BlockFn&& fn) {
    const std::uint64_t bits = total * 8;
    buf[buf_len++] = 0x80;
    if (buf_len > 56) {
        std::memset(buf + buf_len, 0, 64 - buf_len);
        fn(buf);
        buf_len = 0;
    }
    std::memset(buf + buf_len, 0, 56 - buf_len);
    for (int i = 0; i < 8; ++i) buf[56 + i] = std::uint8_t(bits >> (56 - 8 * i));
    fn(buf);
    buf_len = 0;
}

std::mutex g_random_mutex;
RandomSource g_random_source;

bool default_random(void* out, std::size_t len) {
#if defined(__linux__)
    auto* p = static_cast<std::uint8_t*>(out);
    while (len > 0) {
        ssize_t n = getrandom(p, len, 0);
        if (n < 0) break;
        p += n;
        len -= std::size_t(n);
    }
    if (len == 0) return true;
    out = p;
#endif
#if defined(__unix__) || defined(__APPLE__)
    int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    auto* q = static_cast<std::uint8_t*>(out);
    while (len > 0) {
        ssize_t n = ::read(fd, q, len);
        if (n <= 0) { ::close(fd); return false; }
        q += n;
        len -= std::size_t(n);
    }
    ::close(fd);
    return true;
#elif defined(_WIN32)
    // Fails closed: a length one call cannot take, or any status but STATUS_SUCCESS, is a failure.
    // On success BCryptGenRandom has filled all `len` bytes.
    if (len > ULONG_MAX) return false;
    NTSTATUS st = ::BCryptGenRandom(nullptr, static_cast<PUCHAR>(out), static_cast<ULONG>(len),
                                    BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return st == 0;
#else
    (void)out; (void)len;
    return false;  // platform must call set_random_source()
#endif
}

}  // namespace

Sha256::Sha256()
    : h_{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19} {}

void Sha256::block(const std::uint8_t* p) {
    std::uint32_t w[64];
    for (int i = 0; i < 16; ++i) w[i] = load_be32(p + 4 * i);
    for (int i = 16; i < 64; ++i) {
        std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    std::uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4], f = h_[5], g = h_[6], h = h_[7];
    for (int i = 0; i < 64; ++i) {
        std::uint32_t t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        std::uint32_t t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d; h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += h;
}

void Sha256::update(const void* data, std::size_t len) {
    const auto* p = static_cast<const std::uint8_t*>(data);
    total_ += len;
    while (len > 0) {
        std::size_t take = std::min(len, 64 - buf_len_);
        std::memcpy(buf_ + buf_len_, p, take);
        buf_len_ += take; p += take; len -= take;
        if (buf_len_ == 64) { block(buf_); buf_len_ = 0; }
    }
}

Digest256 Sha256::finish() {
    md_finish(buf_, buf_len_, total_, [this](const std::uint8_t* b) { block(b); });
    Digest256 out;
    for (int i = 0; i < 8; ++i) store_be32(out.data() + 4 * i, h_[i]);
    return out;
}

Digest256 sha256(const void* data, std::size_t len) {
    Sha256 s;
    s.update(data, len);
    return s.finish();
}

Digest160 sha1(const void* data, std::size_t len) {
    std::uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    auto block = [&h](const std::uint8_t* p) {
        std::uint32_t w[80];
        for (int i = 0; i < 16; ++i) w[i] = load_be32(p + 4 * i);
        for (int i = 16; i < 80; ++i) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; ++i) {
            std::uint32_t f, k;
            if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999; }
            else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6; }
            std::uint32_t t = rotl(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl(b, 30); b = a; a = t;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    };
    const auto* p = static_cast<const std::uint8_t*>(data);
    std::uint8_t buf[64];
    std::size_t buf_len = 0;
    for (std::size_t n = len; n >= 64; n -= 64, p += 64) block(p);
    buf_len = len % 64;
    std::memcpy(buf, p, buf_len);
    md_finish(buf, buf_len, len, block);
    Digest160 out;
    for (int i = 0; i < 5; ++i) store_be32(out.data() + 4 * i, h[i]);
    return out;
}

Digest256 hmac_sha256(const void* key, std::size_t key_len, const void* msg, std::size_t msg_len) {
    std::uint8_t k[64] = {};
    if (key_len > 64) {
        Digest256 kh = sha256(key, key_len);
        std::memcpy(k, kh.data(), kh.size());
    } else if (key_len > 0) {
        std::memcpy(k, key, key_len);
    }
    std::uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
    Sha256 inner;
    inner.update(ipad, 64);
    inner.update(msg, msg_len);
    Digest256 ih = inner.finish();
    Sha256 outer;
    outer.update(opad, 64);
    outer.update(ih.data(), ih.size());
    return outer.finish();
}

std::string to_hex(const void* data, std::size_t len) {
    static const char digits[] = "0123456789abcdef";
    const auto* p = static_cast<const std::uint8_t*>(data);
    std::string out(len * 2, '0');
    for (std::size_t i = 0; i < len; ++i) {
        out[2 * i] = digits[p[i] >> 4];
        out[2 * i + 1] = digits[p[i] & 0xF];
    }
    return out;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::optional<Bytes> from_hex(std::string_view hex) {
    if (hex.size() % 2 != 0) return std::nullopt;
    Bytes out(hex.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
        int hi = hex_val(hex[2 * i]), lo = hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        out[i] = std::uint8_t(hi << 4 | lo);
    }
    return out;
}

bool is_lower_hex(std::string_view s, std::size_t len) {
    if (s.size() != len) return false;
    for (char c : s)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

static const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string base64_encode(const void* data, std::size_t len) {
    const auto* p = static_cast<const std::uint8_t*>(data);
    std::string out;
    out.reserve((len + 2) / 3 * 4);
    for (std::size_t i = 0; i < len; i += 3) {
        std::uint32_t v = std::uint32_t(p[i]) << 16;
        if (i + 1 < len) v |= std::uint32_t(p[i + 1]) << 8;
        if (i + 2 < len) v |= p[i + 2];
        out += kB64[(v >> 18) & 63];
        out += kB64[(v >> 12) & 63];
        out += i + 1 < len ? kB64[(v >> 6) & 63] : '=';
        out += i + 2 < len ? kB64[v & 63] : '=';
    }
    return out;
}

std::optional<Bytes> base64_decode(std::string_view s) {
    if (s.size() % 4 != 0) return std::nullopt;
    Bytes out;
    out.reserve(s.size() / 4 * 3);
    for (std::size_t i = 0; i < s.size(); i += 4) {
        std::uint32_t v = 0;
        int pad = 0;
        for (int j = 0; j < 4; ++j) {
            char c = s[i + j];
            int d;
            if (c == '=') {
                // padding only allowed in the last two positions of the last quantum
                if (i + 4 != s.size() || j < 2) return std::nullopt;
                ++pad;
                d = 0;
            } else {
                if (pad) return std::nullopt;
                const char* f = std::strchr(kB64, c);
                if (!f || c == '\0') return std::nullopt;
                d = int(f - kB64);
            }
            v = (v << 6) | std::uint32_t(d);
        }
        out.push_back(std::uint8_t(v >> 16));
        if (pad < 2) out.push_back(std::uint8_t(v >> 8));
        if (pad < 1) out.push_back(std::uint8_t(v));
    }
    return out;
}

bool constant_time_equal(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    return diff == 0;
}

void set_random_source(RandomSource source) {
    std::lock_guard<std::mutex> lock(g_random_mutex);
    g_random_source = std::move(source);
}

bool random_bytes(void* out, std::size_t len) {
    RandomSource src;
    {
        std::lock_guard<std::mutex> lock(g_random_mutex);
        src = g_random_source;
    }
    return src ? src(out, len) : default_random(out, len);
}

std::string random_hex(std::size_t num_bytes) {
    Bytes b(num_bytes);
    if (!random_bytes(b.data(), b.size())) throw std::runtime_error("nova: random source failed");
    return to_hex(b);
}

}  // namespace nova::protocol
