// SPDX-License-Identifier: Apache-2.0
// Known-answer tests: SHA-256 (FIPS 180-2 examples), SHA-1 (RFC 3174),
// HMAC-SHA256 (RFC 4231), base64 (RFC 4648), plus NOVA proof vectors
// (PROTOCOL.md Appendix A).
#include <cstring>

#include "nova/protocol/auth.hpp"
#include "nova/protocol/crypto.hpp"
#include "nova_test.hpp"

using namespace nova::protocol;

static std::string hex_of(const std::string& s) { return to_hex(s.data(), s.size()); }

TEST_CASE(sha256_nist_vectors) {
    CHECK_EQ(to_hex(sha256("")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK_EQ(to_hex(sha256("abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK_EQ(to_hex(sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
             "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    std::string million(1000000, 'a');
    CHECK_EQ(to_hex(sha256(million)), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    // Incremental updates across block boundaries give the same digest.
    Sha256 s;
    for (std::size_t i = 0; i < million.size(); i += 777) s.update(million.data() + i, std::min<std::size_t>(777, million.size() - i));
    CHECK_EQ(to_hex(s.finish()), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    // Padding edge cases: 55, 56, 63, 64 bytes.
    CHECK_EQ(to_hex(sha256(std::string(55, 'a'))), "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318");
    CHECK_EQ(to_hex(sha256(std::string(56, 'a'))), "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a");
    CHECK_EQ(to_hex(sha256(std::string(64, 'a'))), "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb");
}

TEST_CASE(sha1_rfc3174_vectors) {
    CHECK_EQ(to_hex(sha1("abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
    CHECK_EQ(to_hex(sha1("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
             "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    CHECK_EQ(to_hex(sha1(std::string(1000000, 'a'))), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
    std::string t4;
    for (int i = 0; i < 80; ++i) t4 += "01234567";
    CHECK_EQ(to_hex(sha1(t4)), "dea356a2cddd90c7a7ecedc5ebb563934f460452");
}

TEST_CASE(hmac_sha256_rfc4231_vectors) {
    auto h = [](const std::string& key, const std::string& msg) {
        return to_hex(hmac_sha256(key.data(), key.size(), msg.data(), msg.size()));
    };
    CHECK_EQ(h(std::string(20, '\x0b'), "Hi There"), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    CHECK_EQ(h("Jefe", "what do ya want for nothing?"),
             "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    CHECK_EQ(h(std::string(20, '\xaa'), std::string(50, '\xdd')),
             "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
    std::string k4;
    for (int i = 1; i <= 25; ++i) k4 += char(i);
    CHECK_EQ(h(k4, std::string(50, '\xcd')), "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");
    CHECK_EQ(h(std::string(131, '\xaa'), "Test Using Larger Than Block-Size Key - Hash Key First"),
             "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    CHECK_EQ(h(std::string(131, '\xaa'),
               "This is a test using a larger than block-size key and a larger than block-size data. The key needs "
               "to be hashed before being used by the HMAC algorithm."),
             "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");
}

TEST_CASE(hex_and_base64) {
    CHECK_EQ(hex_of("\x01\xab\xff"), "01abff");
    auto b = from_hex("01ABff");
    REQUIRE(b.has_value());
    CHECK_EQ(b->size(), 3u);
    CHECK((*b)[1] == 0xab);
    CHECK(!from_hex("abc").has_value());
    CHECK(!from_hex("zz").has_value());
    CHECK(is_lower_hex("00ff", 4));
    CHECK(!is_lower_hex("00FF", 4));
    CHECK(!is_lower_hex("00f", 4));
    // RFC 4648 §10
    const char* plain[] = {"", "f", "fo", "foo", "foob", "fooba", "foobar"};
    const char* enc[] = {"", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"};
    for (int i = 0; i < 7; ++i) {
        CHECK_EQ(base64_encode(plain[i], std::strlen(plain[i])), std::string(enc[i]));
        auto d = base64_decode(enc[i]);
        REQUIRE(d.has_value());
        CHECK_EQ(std::string(d->begin(), d->end()), std::string(plain[i]));
    }
    CHECK(!base64_decode("Zg=").has_value());
    CHECK(!base64_decode("Z===").has_value());
    CHECK(!base64_decode("Zg=a").has_value());
    CHECK(!base64_decode("Zm9v!A==").has_value());
    CHECK(constant_time_equal("abc", "abc"));
    CHECK(!constant_time_equal("abc", "abd"));
    CHECK(!constant_time_equal("abc", "ab"));
}

TEST_CASE(random_source_hook) {
    auto a = random_hex(16), b = random_hex(16);
    CHECK_EQ(a.size(), 32u);
    CHECK(a != b);
    set_random_source([](void* out, std::size_t len) { std::memset(out, 0x42, len); return true; });
    CHECK_EQ(random_hex(2), "4242");
    CHECK_EQ(generate_pairing_code().size(), 6u);
    set_random_source([](void*, std::size_t) { return false; });
    bool threw = false;
    try { (void)random_hex(4); } catch (const std::runtime_error&) { threw = true; }
    CHECK(threw);
    set_random_source(nullptr);
#if defined(_WIN64)
    // The Windows default (BCryptGenRandom) refuses a length one call cannot fill (the guard runs before any write).
    unsigned char byte = 0;
    CHECK(!random_bytes(&byte, std::size_t(0xffffffffu) + 1));
#endif
    CHECK_EQ(generate_nonce().size(), 32u);
    CHECK(is_lower_hex(generate_device_secret(), 64));
    auto code = generate_pairing_code();
    CHECK_EQ(code.size(), 6u);
    for (char c : code) CHECK(c >= '0' && c <= '9');
}

// Shared with PROTOCOL.md Appendix A; independently computed with Python's hmac module.
namespace {
const char* kCode = "123456";
const char* kPairingId = "p-0001";
const char* kClientNonce = "000102030405060708090a0b0c0d0e0f";
const char* kServerNonce = "0f0e0d0c0b0a09080706050403020100";
const char* kSecret = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
}  // namespace

TEST_CASE(proof_vectors) {
    CHECK_EQ(pairing_proof(kCode, kPairingId, kClientNonce),
             "0d150dcaf907edd6feee9166593ce849db1674277bafcf467723aeb13d0d71cf");
    CHECK_EQ(login_proof(kSecret, kServerNonce, kClientNonce).value_or(""),
             "f8d7a9a99390edf55f8f28be11a747cb6ae9a42ee47bcb6aab42294daa519a9e");
    auto sk = derive_session_key(kSecret, kServerNonce, kClientNonce);
    REQUIRE(sk.has_value());
    CHECK_EQ(to_hex(*sk), "efe40f15a47b610223f7fead6ee4fcc36ca8b05411c76a7db6884483fe345b6a");
    CHECK(!login_proof("abcd", kServerNonce, kClientNonce).has_value());
    CHECK(!login_proof(std::string(64, 'x'), kServerNonce, kClientNonce).has_value());
}

TEST_CASE(mac_vector_and_replay_rules) {
    auto sk = *derive_session_key(kSecret, kServerNonce, kClientNonce);
    Request r;
    r.id = "c-1";
    r.method = "system.getInfo";
    std::string wire = sign_request(r, 1, sk);
    // PROTOCOL.md Appendix A: "mac" is the last member.
    CHECK_EQ(wire,
             R"({"id":"c-1","method":"system.getInfo","params":{},"protocol":"nova.bridge","seq":1,"version":"1.0","mac":"aa70ea742b2edd983baf27de1dbd067df4ba9e1d3fb99fbe4176d3a96d798580"})");
    auto decoded = decode_request(wire);
    REQUIRE(decoded);
    CHECK(verify_mac(sk, wire, *decoded.value->mac));
    CHECK_EQ(encode(*decoded.value), wire);  // encode() keeps "mac" last

    // Tampering with any byte (here: seq) breaks the mac.
    std::string tampered = wire;
    tampered.replace(tampered.find("\"seq\":1"), 7, "\"seq\":2");
    CHECK(!verify_mac(sk, tampered, *decoded.value->mac));
    // Wrong key.
    Digest256 other = sk;
    other[0] ^= 1;
    CHECK(!verify_mac(other, wire, *decoded.value->mac));
    // Parsed mac must equal the signed one.
    CHECK(!verify_mac(sk, wire, std::string(64, '0')));
    // No mac at all; trailing whitespace after the object.
    CHECK(!verify_mac(sk, R"({"id":"c-1"})", ""));
    CHECK(!verify_mac(sk, wire + " ", *decoded.value->mac));
    // compute_mac needs the text to end with "mac":""}.
    CHECK(!compute_mac(sk, R"({"id":"c-1"})").has_value());
    CHECK(!compute_mac(sk, R"({"mac":"","id":"c-1"})").has_value());

    // Same HMAC, but "mac" placed first (the pre-0.1.1 layout): not canonical, rejected.
    std::string mac_first = R"({"id":"c-1","mac":"","method":"system.getInfo","params":{},"protocol":"nova.bridge","seq":1,"version":"1.0"})";
    std::string mac_first_hex = to_hex(hmac_sha256(sk, mac_first));
    mac_first.insert(mac_first.find(R"("mac":"")") + 7, mac_first_hex);
    CHECK(!verify_mac(sk, mac_first, mac_first_hex));
}

TEST_CASE(mac_nested_in_params_vector) {
    // PROTOCOL.md Appendix A: a nested "mac" inside params is ordinary data.
    auto sk = *derive_session_key(kSecret, kServerNonce, kClientNonce);
    Request r;
    r.id = "c-2";
    r.method = "system.getStatus";
    r.params = {{"note", {{"mac", std::string(64, 'a')}}}};
    std::string wire = sign_request(r, 2, sk);
    CHECK_EQ(wire, R"({"id":"c-2","method":"system.getStatus","params":{"note":{"mac":")" + std::string(64, 'a') +
                       R"("}},"protocol":"nova.bridge","seq":2,"version":"1.0","mac":"571243fabc9e7f7ec6511d2aefde99607cdc947e77203fd1f6643dd699690691"})");
    auto decoded = decode_request(wire);
    REQUIRE(decoded);
    CHECK_EQ(*decoded.value->mac, "571243fabc9e7f7ec6511d2aefde99607cdc947e77203fd1f6643dd699690691");
    CHECK(verify_mac(sk, wire, *decoded.value->mac));
    // The nested value is not the signature.
    CHECK(!verify_mac(sk, wire, std::string(64, 'a')));
}

TEST_CASE(hmac_key_is_decoded_secret) {
    // PROTOCOL.md Appendix A: the key is the 32 bytes decoded from device_secret, not its 64 ASCII chars.
    std::string msg = std::string("nova-login|") + kServerNonce + "|" + kClientNonce;
    CHECK_EQ(to_hex(hmac_sha256(*from_hex(kSecret), msg)),
             "f8d7a9a99390edf55f8f28be11a747cb6ae9a42ee47bcb6aab42294daa519a9e");
    Bytes ascii(kSecret, kSecret + 64);
    CHECK_EQ(to_hex(hmac_sha256(ascii, msg)), "a7787786f2156f1c19390bc4042ca20b132c1432d50700816025d7571a1b6210");
}

NOVA_TEST_MAIN()
