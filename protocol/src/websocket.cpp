// SPDX-License-Identifier: Apache-2.0
#include "nova/protocol/websocket.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>

#include "nova/protocol/crypto.hpp"

namespace nova::protocol::ws {

namespace {

std::string lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = char(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
    return s;
}

// Case-insensitive search for `token` in a comma separated header value.
bool header_has_token(const std::string& value, std::string_view token) {
    std::string v = lower(value);
    std::size_t start = 0;
    while (start <= v.size()) {
        std::size_t comma = v.find(',', start);
        if (comma == std::string::npos) comma = v.size();
        if (trim(std::string_view(v).substr(start, comma - start)) == token) return true;
        start = comma + 1;
    }
    return false;
}

// Splits "start line\r\nheaders\r\n\r\n". Returns Incomplete/Invalid/Ok.
ParseStatus split_head(std::string_view buf, std::string& start_line, std::map<std::string, std::string>& headers,
                       std::size_t& consumed, std::string& error) {
    auto end = buf.find("\r\n\r\n");
    if (end == std::string_view::npos) {
        if (buf.size() > kMaxHandshakeBytes) { error = "handshake too large"; return ParseStatus::Invalid; }
        return ParseStatus::Incomplete;
    }
    if (end + 4 > kMaxHandshakeBytes) { error = "handshake too large"; return ParseStatus::Invalid; }
    consumed = end + 4;
    std::string_view head = buf.substr(0, end);
    auto eol = head.find("\r\n");
    start_line = std::string(head.substr(0, eol));
    std::size_t pos = eol == std::string_view::npos ? head.size() : eol + 2;
    while (pos < head.size()) {
        auto next = head.find("\r\n", pos);
        if (next == std::string_view::npos) next = head.size();
        std::string_view line = head.substr(pos, next - pos);
        auto colon = line.find(':');
        if (colon == std::string_view::npos || colon == 0) { error = "malformed header line"; return ParseStatus::Invalid; }
        std::string name = lower(line.substr(0, colon));
        std::string value(trim(line.substr(colon + 1)));
        auto it = headers.find(name);
        if (it != headers.end()) it->second += ", " + value;  // RFC 7230 combining
        else headers.emplace(std::move(name), std::move(value));
        pos = next + 2;
    }
    return ParseStatus::Ok;
}

}  // namespace

// ------------------------------------------------------------------ frames

std::string encode_frame(Opcode op, std::string_view payload, bool fin, std::optional<MaskKey> mask) {
    std::string out;
    out.reserve(payload.size() + 14);
    out.push_back(char((fin ? 0x80 : 0x00) | std::uint8_t(op)));
    std::uint8_t mask_bit = mask ? 0x80 : 0x00;
    std::uint64_t len = payload.size();
    if (len < 126) {
        out.push_back(char(mask_bit | len));
    } else if (len <= 0xFFFF) {
        out.push_back(char(mask_bit | 126));
        out.push_back(char(len >> 8));
        out.push_back(char(len & 0xFF));
    } else {
        out.push_back(char(mask_bit | 127));
        for (int i = 7; i >= 0; --i) out.push_back(char((len >> (8 * i)) & 0xFF));
    }
    if (mask) {
        out.append(reinterpret_cast<const char*>(mask->data()), 4);
        for (std::size_t i = 0; i < payload.size(); ++i) out.push_back(char(payload[i] ^ (*mask)[i % 4]));
    } else {
        out.append(payload);
    }
    return out;
}

std::string encode_message(Role sender, Opcode op, std::string_view payload) {
    if (sender == Role::Client) {
        MaskKey key;
        if (!random_bytes(key.data(), key.size())) throw std::runtime_error("nova: random source failed");
        return encode_frame(op, payload, true, key);
    }
    return encode_frame(op, payload, true, std::nullopt);
}

std::string encode_close(Role sender, std::uint16_t code, std::string_view reason) {
    std::string payload;
    payload.push_back(char(code >> 8));
    payload.push_back(char(code & 0xFF));
    payload.append(reason.substr(0, 123));
    return encode_message(sender, Opcode::Close, payload);
}

bool is_valid_utf8(std::string_view s) {
    std::size_t i = 0;
    while (i < s.size()) {
        auto c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) { ++i; continue; }
        std::size_t n;
        std::uint32_t cp;
        if ((c & 0xE0) == 0xC0) { n = 1; cp = c & 0x1F; }
        else if ((c & 0xF0) == 0xE0) { n = 2; cp = c & 0x0F; }
        else if ((c & 0xF8) == 0xF0) { n = 3; cp = c & 0x07; }
        else return false;
        if (i + n >= s.size()) return false;
        for (std::size_t k = 1; k <= n; ++k) {
            auto cc = static_cast<unsigned char>(s[i + k]);
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (cc & 0x3F);
        }
        if ((n == 1 && cp < 0x80) || (n == 2 && cp < 0x800) || (n == 3 && cp < 0x10000) || cp > 0x10FFFF ||
            (cp >= 0xD800 && cp <= 0xDFFF))
            return false;
        i += n + 1;
    }
    return true;
}

void Decoder::feed(const void* data, std::size_t len) {
    if (pos_ > 0 && pos_ == buf_.size()) { buf_.clear(); pos_ = 0; }
    else if (pos_ > 65536) { buf_.erase(0, pos_); pos_ = 0; }
    buf_.append(static_cast<const char*>(data), len);
}

Decoder::Status Decoder::fail(std::uint16_t code, std::string reason) {
    failed_ = true;
    error_code_ = code;
    error_reason_ = std::move(reason);
    return Status::Error;
}

Decoder::Status Decoder::next(Message& out) {
    if (failed_) return Status::Error;
    for (;;) {
        std::size_t avail = buf_.size() - pos_;
        if (avail < 2) return Status::NeedMore;
        const auto* p = reinterpret_cast<const std::uint8_t*>(buf_.data() + pos_);
        bool fin = p[0] & 0x80;
        if (p[0] & 0x70) return fail(close_code::ProtocolError, "reserved bits set");
        auto op = Opcode(p[0] & 0x0F);
        bool masked = p[1] & 0x80;
        std::uint64_t len = p[1] & 0x7F;
        std::size_t hdr = 2;
        if (len == 126) {
            if (avail < 4) return Status::NeedMore;
            len = (std::uint64_t(p[2]) << 8) | p[3];
            hdr = 4;
        } else if (len == 127) {
            if (avail < 10) return Status::NeedMore;
            len = 0;
            for (int i = 0; i < 8; ++i) len = (len << 8) | p[2 + i];
            if (len >> 63) return fail(close_code::ProtocolError, "invalid length");
            hdr = 10;
        }
        bool control = (std::uint8_t(op) & 0x08) != 0;
        bool known = op == Opcode::Continuation || op == Opcode::Text || op == Opcode::Binary ||
                     op == Opcode::Close || op == Opcode::Ping || op == Opcode::Pong;
        if (!known) return fail(close_code::ProtocolError, "unknown opcode");
        if (control && (!fin || len > 125)) return fail(close_code::ProtocolError, "invalid control frame");
        if (role_ == Role::Server && !masked) return fail(close_code::ProtocolError, "client frames must be masked");
        if (role_ == Role::Client && masked) return fail(close_code::ProtocolError, "server frames must not be masked");
        if (len > max_ || (!control && frag_.size() + len > max_))
            return fail(close_code::MessageTooBig, "message too big");
        if (masked) hdr += 4;
        if (avail < hdr + len) return Status::NeedMore;

        std::string payload(buf_.data() + pos_ + hdr, std::size_t(len));
        if (masked) {
            const std::uint8_t* key = p + hdr - 4;
            for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = char(payload[i] ^ key[i % 4]);
        }
        pos_ += hdr + std::size_t(len);

        if (control) {
            out = Message{};
            out.opcode = op;
            if (op == Opcode::Close) {
                if (payload.size() == 1) return fail(close_code::ProtocolError, "invalid close payload");
                if (payload.size() >= 2) {
                    out.close_code = std::uint16_t((std::uint8_t(payload[0]) << 8) | std::uint8_t(payload[1]));
                    out.close_reason = payload.substr(2);
                    if (!is_valid_utf8(out.close_reason)) return fail(close_code::InvalidPayload, "invalid UTF-8");
                } else {
                    out.close_code = 1005;
                }
            }
            out.payload = std::move(payload);
            return Status::Message;
        }

        if (op == Opcode::Continuation) {
            if (!in_fragment_) return fail(close_code::ProtocolError, "unexpected continuation");
            frag_ += payload;
        } else {
            if (in_fragment_) return fail(close_code::ProtocolError, "expected continuation");
            frag_op_ = op;
            frag_ = std::move(payload);
            in_fragment_ = true;
        }
        if (!fin) continue;
        in_fragment_ = false;
        if (frag_op_ == Opcode::Text && !is_valid_utf8(frag_)) return fail(close_code::InvalidPayload, "invalid UTF-8");
        out = Message{};
        out.opcode = frag_op_;
        out.payload = std::move(frag_);
        frag_.clear();
        return Status::Message;
    }
}

// ------------------------------------------------------------------ handshake

std::string make_client_key() {
    std::uint8_t raw[16];
    if (!random_bytes(raw, sizeof raw)) throw std::runtime_error("nova: random source failed");
    return base64_encode(raw, sizeof raw);
}

std::string compute_accept(std::string_view client_key) {
    std::string s(client_key);
    s += "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    auto d = sha1(s);
    return base64_encode(d.data(), d.size());
}

std::string make_upgrade_request(std::string_view host, std::uint16_t port, std::string_view path,
                                 std::string_view client_key) {
    std::string h(host);
    if (h.find(':') != std::string::npos && h.front() != '[') h = "[" + h + "]";  // IPv6 literal
    std::string req = "GET ";
    req.append(path).append(" HTTP/1.1\r\nHost: ").append(h).append(":").append(std::to_string(port));
    req.append("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ").append(client_key);
    req.append("\r\nSec-WebSocket-Version: 13\r\nUser-Agent: nova-sdk/" NOVA_SDK_VERSION_STRING "\r\n\r\n");
    return req;
}

ParseStatus parse_upgrade_request(std::string_view buf, UpgradeRequest& out, std::size_t& consumed,
                                  std::string& error) {
    std::string start;
    out.headers.clear();
    auto st = split_head(buf, start, out.headers, consumed, error);
    if (st != ParseStatus::Ok) return st;
    auto sp1 = start.find(' ');
    auto sp2 = start.rfind(' ');
    if (sp1 == std::string::npos || sp1 == sp2) { error = "malformed request line"; return ParseStatus::Invalid; }
    out.method = start.substr(0, sp1);
    out.path = start.substr(sp1 + 1, sp2 - sp1 - 1);
    std::string version = start.substr(sp2 + 1);
    if (out.method != "GET" || version != "HTTP/1.1") { error = "expected GET HTTP/1.1"; return ParseStatus::Invalid; }
    auto get = [&](const char* name) -> std::string {
        auto it = out.headers.find(name);
        return it == out.headers.end() ? std::string() : it->second;
    };
    if (get("host").empty()) { error = "missing Host"; return ParseStatus::Invalid; }
    if (!header_has_token(get("upgrade"), "websocket")) { error = "missing Upgrade: websocket"; return ParseStatus::Invalid; }
    if (!header_has_token(get("connection"), "upgrade")) { error = "missing Connection: Upgrade"; return ParseStatus::Invalid; }
    if (get("sec-websocket-version") != "13") { error = "unsupported Sec-WebSocket-Version"; return ParseStatus::Invalid; }
    out.key = get("sec-websocket-key");
    auto decoded = base64_decode(out.key);
    if (!decoded || decoded->size() != 16) { error = "invalid Sec-WebSocket-Key"; return ParseStatus::Invalid; }
    return ParseStatus::Ok;
}

std::string make_upgrade_response(std::string_view client_key) {
    std::string r = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    "Sec-WebSocket-Accept: ";
    r.append(compute_accept(client_key)).append("\r\n\r\n");
    return r;
}

std::string make_http_error(int status, std::string_view reason) {
    std::string body(reason);
    body += "\n";
    std::string r = "HTTP/1.1 " + std::to_string(status) + " " + std::string(reason) +
                    "\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: " +
                    std::to_string(body.size()) + "\r\n\r\n" + body;
    return r;
}

ParseStatus parse_upgrade_response(std::string_view buf, std::string_view client_key, std::size_t& consumed,
                                   std::string& error) {
    std::string start;
    std::map<std::string, std::string> headers;
    auto st = split_head(buf, start, headers, consumed, error);
    if (st != ParseStatus::Ok) return st;
    if (start.rfind("HTTP/1.1 101", 0) != 0) { error = "server refused upgrade: " + start; return ParseStatus::Invalid; }
    auto get = [&](const char* name) -> std::string {
        auto it = headers.find(name);
        return it == headers.end() ? std::string() : it->second;
    };
    if (!header_has_token(get("upgrade"), "websocket") || !header_has_token(get("connection"), "upgrade")) {
        error = "missing Upgrade/Connection headers";
        return ParseStatus::Invalid;
    }
    if (get("sec-websocket-accept") != compute_accept(client_key)) {
        error = "Sec-WebSocket-Accept mismatch";
        return ParseStatus::Invalid;
    }
    return ParseStatus::Ok;
}

}  // namespace nova::protocol::ws
