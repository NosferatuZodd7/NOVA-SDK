// SPDX-License-Identifier: Apache-2.0
// RFC 6455 codec: handshake, masking, fragmentation, control frames, limits.
#include "nova/protocol/crypto.hpp"
#include "nova/protocol/websocket.hpp"
#include "nova_test.hpp"

using namespace nova::protocol::ws;

static Decoder::Status feed_all(Decoder& d, const std::string& bytes, Message& m) {
    d.feed(bytes);
    return d.next(m);
}

TEST_CASE(accept_key_rfc6455_example) {
    CHECK_EQ(compute_accept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}

TEST_CASE(handshake_round_trip) {
    std::string key = make_client_key();
    std::string req = make_upgrade_request("192.0.2.10", 7710, "/nova/v1", key);
    UpgradeRequest parsed;
    std::size_t consumed = 0;
    std::string err;
    // Incomplete input.
    CHECK(parse_upgrade_request(req.substr(0, 20), parsed, consumed, err) == ParseStatus::Incomplete);
    REQUIRE(parse_upgrade_request(req + "trailing", parsed, consumed, err) == ParseStatus::Ok);
    CHECK_EQ(consumed, req.size());
    CHECK_EQ(parsed.path, "/nova/v1");
    CHECK_EQ(parsed.key, key);
    CHECK_EQ(parsed.headers["host"], "192.0.2.10:7710");

    std::string resp = make_upgrade_response(parsed.key);
    CHECK(parse_upgrade_response(resp, key, consumed, err) == ParseStatus::Ok);
    CHECK(parse_upgrade_response(resp, make_client_key(), consumed, err) == ParseStatus::Invalid);
    CHECK(parse_upgrade_response(make_http_error(404, "Not Found"), key, consumed, err) == ParseStatus::Invalid);
}

TEST_CASE(handshake_rejects_bad_requests) {
    UpgradeRequest r;
    std::size_t c;
    std::string err;
    auto base = [](const std::string& extra_or_override) {
        return "GET /nova/v1 HTTP/1.1\r\nHost: h\r\n" + extra_or_override + "\r\n";
    };
    const std::string good_hdrs =
        "Upgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n";
    CHECK(parse_upgrade_request(base(good_hdrs), r, c, err) == ParseStatus::Ok);
    CHECK(parse_upgrade_request("POST /nova/v1 HTTP/1.1\r\nHost: h\r\n" + good_hdrs + "\r\n", r, c, err) ==
          ParseStatus::Invalid);
    CHECK(parse_upgrade_request(base("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"),
                                r, c, err) == ParseStatus::Invalid);
    CHECK(parse_upgrade_request(base("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "
                                     "dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n"),
                                r, c, err) == ParseStatus::Invalid);
    CHECK(parse_upgrade_request(base("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: c2hvcnQ=\r\n"
                                     "Sec-WebSocket-Version: 13\r\n"),
                                r, c, err) == ParseStatus::Invalid);
    CHECK(parse_upgrade_request(std::string(kMaxHandshakeBytes + 1, 'a'), r, c, err) == ParseStatus::Invalid);
}

TEST_CASE(masked_client_frame_decoded_by_server) {
    Decoder server(Role::Server);
    Message m;
    std::string payload = "hello";
    std::string frame = encode_frame(Opcode::Text, payload, true, MaskKey{0x37, 0xfa, 0x21, 0x3d});
    // RFC 6455 §5.7 example: masked "Hello".
    std::string rfc = encode_frame(Opcode::Text, "Hello", true, MaskKey{0x37, 0xfa, 0x21, 0x3d});
    CHECK_EQ(nova::protocol::to_hex(rfc.data(), rfc.size()), "818537fa213d7f9f4d5158");
    REQUIRE(feed_all(server, frame, m) == Decoder::Status::Message);
    CHECK(m.opcode == Opcode::Text);
    CHECK_EQ(m.payload, payload);
    // Unmasked frame to a server is a protocol error.
    Decoder s2(Role::Server);
    CHECK(feed_all(s2, encode_frame(Opcode::Text, "x"), m) == Decoder::Status::Error);
    CHECK_EQ(s2.error_code(), close_code::ProtocolError);
    // Masked frame to a client is a protocol error.
    Decoder c2(Role::Client);
    CHECK(feed_all(c2, encode_message(Role::Client, Opcode::Text, "x"), m) == Decoder::Status::Error);
}

TEST_CASE(byte_by_byte_and_lengths) {
    for (std::size_t len : {0u, 125u, 126u, 65535u, 65536u, 200000u}) {
        Decoder client(Role::Client);
        std::string payload(len, 'z');
        std::string frame = encode_message(Role::Server, Opcode::Binary, payload);
        Message m;
        Decoder::Status st = Decoder::Status::NeedMore;
        if (len <= 126) {
            for (char ch : frame) {
                REQUIRE(st == Decoder::Status::NeedMore);
                client.feed(&ch, 1);
                st = client.next(m);
            }
        } else {
            st = feed_all(client, frame, m);
        }
        REQUIRE(st == Decoder::Status::Message);
        CHECK(m.opcode == Opcode::Binary);
        CHECK_EQ(m.payload.size(), len);
    }
}

TEST_CASE(fragmentation_with_interleaved_ping) {
    Decoder server(Role::Server);
    MaskKey k{1, 2, 3, 4};
    std::string bytes = encode_frame(Opcode::Text, "Hel", false, k) + encode_frame(Opcode::Ping, "p", true, k) +
                        encode_frame(Opcode::Continuation, "lo ", false, k) +
                        encode_frame(Opcode::Continuation, "world", true, k);
    server.feed(bytes);
    Message m;
    REQUIRE(server.next(m) == Decoder::Status::Message);
    CHECK(m.opcode == Opcode::Ping);
    CHECK_EQ(m.payload, "p");
    REQUIRE(server.next(m) == Decoder::Status::Message);
    CHECK(m.opcode == Opcode::Text);
    CHECK_EQ(m.payload, "Hello world");
    CHECK(server.next(m) == Decoder::Status::NeedMore);
}

TEST_CASE(protocol_violations) {
    Message m;
    {
        Decoder d(Role::Client);
        CHECK(feed_all(d, encode_frame(Opcode::Continuation, "x"), m) == Decoder::Status::Error);
    }
    {
        Decoder d(Role::Client);
        CHECK(feed_all(d, encode_frame(Opcode::Text, "a", false) + encode_frame(Opcode::Text, "b"), m) ==
              Decoder::Status::Error);
    }
    {
        Decoder d(Role::Client);
        CHECK(feed_all(d, encode_frame(Opcode::Ping, std::string(126, 'p')), m) == Decoder::Status::Error);
    }
    {
        Decoder d(Role::Client);
        CHECK(feed_all(d, encode_frame(Opcode::Ping, "x", false), m) == Decoder::Status::Error);
    }
    {
        Decoder d(Role::Client);
        std::string f = encode_frame(Opcode::Text, "x");
        f[0] = char(f[0] | 0x40);  // RSV1
        CHECK(feed_all(d, f, m) == Decoder::Status::Error);
    }
    {
        Decoder d(Role::Client);
        std::string f = encode_frame(Opcode::Text, "x");
        f[0] = char((f[0] & 0xF0) | 0x3);  // reserved opcode
        CHECK(feed_all(d, f, m) == Decoder::Status::Error);
    }
    {
        Decoder d(Role::Client);
        CHECK(feed_all(d, encode_frame(Opcode::Text, "\xc3\x28"), m) == Decoder::Status::Error);
        CHECK_EQ(d.error_code(), close_code::InvalidPayload);
    }
    {
        Decoder d(Role::Client);
        CHECK(feed_all(d, encode_frame(Opcode::Close, "x"), m) == Decoder::Status::Error);
    }
}

TEST_CASE(size_limit_closes_with_1009) {
    Decoder d(Role::Client, 1024);
    Message m;
    // Rejected from the header alone, before the payload arrives.
    std::string f = encode_frame(Opcode::Text, std::string(2000, 'a'));
    d.feed(f.substr(0, 4));
    CHECK(d.next(m) == Decoder::Status::Error);
    CHECK_EQ(d.error_code(), close_code::MessageTooBig);
    // Fragments adding up past the limit are rejected too.
    Decoder d2(Role::Client, 1024);
    CHECK(feed_all(d2, encode_frame(Opcode::Text, std::string(600, 'a'), false) +
                          encode_frame(Opcode::Continuation, std::string(600, 'a')),
                   m) == Decoder::Status::Error);
    CHECK_EQ(d2.error_code(), close_code::MessageTooBig);
}

TEST_CASE(close_frames) {
    Decoder d(Role::Server);
    Message m;
    REQUIRE(feed_all(d, encode_close(Role::Client, close_code::GoingAway, "bye"), m) == Decoder::Status::Message);
    CHECK(m.opcode == Opcode::Close);
    CHECK_EQ(m.close_code, close_code::GoingAway);
    CHECK_EQ(m.close_reason, "bye");
    Decoder d2(Role::Client);
    REQUIRE(feed_all(d2, encode_frame(Opcode::Close, ""), m) == Decoder::Status::Message);
    CHECK_EQ(m.close_code, 1005);
}

TEST_CASE(utf8_validation) {
    CHECK(is_valid_utf8("plain"));
    CHECK(is_valid_utf8("\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80"));
    CHECK(!is_valid_utf8("\xc0\xaf"));          // overlong
    CHECK(!is_valid_utf8("\xed\xa0\x80"));      // surrogate
    CHECK(!is_valid_utf8("\xe2\x82"));          // truncated
    CHECK(!is_valid_utf8("\xf4\x90\x80\x80"));  // > U+10FFFF
}
NOVA_TEST_MAIN()
