// SPDX-License-Identifier: Apache-2.0
#include "nova/protocol/envelope.hpp"

#include <algorithm>
#include <regex>

#include "nova/protocol/websocket.hpp"

namespace nova::protocol {

using nlohmann::json;

namespace {

constexpr std::uint64_t kMaxSafeInteger = (std::uint64_t(1) << 53) - 1;  // JS-safe
constexpr std::uint32_t kMaxDeadlineMs = 3600 * 1000;
constexpr std::size_t kMaxIdempotencyKey = 128;

json envelope_base() {
    return json{{"protocol", std::string(kProtocolName)}, {"version", std::string(kProtocolVersion)}};
}

template <typename T>
Decoded<T> fail(ErrorCode code, std::string msg, std::optional<std::string> id = std::nullopt) {
    Decoded<T> d;
    d.error = ErrorInfo::make(code, std::move(msg));
    d.id = std::move(id);
    return d;
}

bool get_uint(const json& j, std::uint64_t& out) {
    if (!j.is_number_integer()) return false;
    if (j.is_number_unsigned()) {
        out = j.get<std::uint64_t>();
    } else {
        auto v = j.get<std::int64_t>();
        if (v < 0) return false;
        out = std::uint64_t(v);
    }
    return out <= kMaxSafeInteger;
}

// Checks "protocol" and "version"; returns an error code or nullopt if ok.
std::optional<std::pair<ErrorCode, std::string>> check_header(const json& j) {
    auto p = j.find("protocol");
    if (p == j.end() || !p->is_string() || p->get<std::string>() != kProtocolName)
        return std::make_pair(ErrorCode::InvalidRequest, std::string("protocol must be \"nova.bridge\""));
    auto v = j.find("version");
    if (v == j.end() || !v->is_string())
        return std::make_pair(ErrorCode::InvalidRequest, std::string("version must be a string"));
    auto major = parse_version_major(v->get<std::string>());
    if (!major) return std::make_pair(ErrorCode::InvalidRequest, std::string("version must be \"major.minor\""));
    if (*major != kProtocolMajor)
        return std::make_pair(ErrorCode::UnsupportedVersion, std::string("unsupported protocol major version"));
    return std::nullopt;
}

}  // namespace

std::size_t utf8_length(std::string_view s) {
    std::size_t n = 0;
    for (unsigned char c : s) n += (c & 0xC0) != 0x80;  // count every byte that starts a code point
    return n;
}

std::string display_safe(std::string_view s) {
    std::string out;
    for (std::size_t i = 0; i < s.size();) {
        auto c = static_cast<unsigned char>(s[i]);
        std::size_t len = c < 0x80 ? 1 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : 4;
        len = std::min(len, s.size() - i);
        std::uint32_t cp = len == 1 ? c : len == 2 ? c & 0x1Fu : len == 3 ? c & 0x0Fu : c & 0x07u;
        for (std::size_t k = 1; k < len; ++k) cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3Fu);
        bool drop = cp < 0x20 || (cp >= 0x7F && cp <= 0x9F) || cp == 0x061C || cp == 0x200E || cp == 0x200F ||
                    (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069);
        if (!drop) out.append(s.substr(i, len));
        i += len;
    }
    return out;
}

std::optional<std::string> notice_text(std::string_view client_name, std::string_view text) {
    if (utf8_length(text) > kMaxNoticeLength) return std::nullopt;
    std::string t = display_safe(text);
    const auto first = t.find_first_not_of(' ');
    if (first == std::string::npos) return std::nullopt;
    t = t.substr(first, t.find_last_not_of(' ') - first + 1);
    return "NOVA (" + display_safe(client_name) + "): " + t;
}

std::optional<std::string> redact_evidence(std::string_view raw) {
    if (!ws::is_valid_utf8(raw) || utf8_length(raw) > kMaxEvidenceInput) return std::nullopt;
    // ASCII-only patterns, applied in this order (protocol/testvectors/verify_redact.py has the same list).
    static const std::pair<std::regex, const char*> kRules[] = {
        {std::regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+"), "<account>"},
        {std::regex("\\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\\b"), "<mac>"},
        {std::regex("\\b[0-9]{1,3}(?:\\.[0-9]{1,3}){3}\\b"), "<ipv4>"},
        {std::regex("\\b[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){7}\\b"), "<ipv6>"},
        {std::regex("(?:[0-9A-Fa-f]{1,4})?(?::[0-9A-Fa-f]{1,4})*::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?"), "<ipv6>"},
        {std::regex("(^|[ =:(\"'])/[^ \"')]*"), "$1<path>"},
        {std::regex("\\b[0-9A-Fa-f]{16,}\\b"), "<hex>"},
        {std::regex("\\b(?=[A-Za-z0-9]*[0-9])(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{10,}\\b"), "<id>"},
    };
    std::string s = display_safe(raw);
    for (const auto& [re, tag] : kRules) s = std::regex_replace(s, re, tag);
    std::size_t cps = 0, i = 0;
    for (; i < s.size(); ++i)
        if ((static_cast<unsigned char>(s[i]) & 0xC0) != 0x80 && cps++ == kMaxEvidenceLength) break;
    return s.substr(0, i);
}

bool is_valid_title_id(std::string_view id) {
    if (id.size() != 9) return false;
    for (std::size_t i = 0; i < 9; ++i)
        if (i < 4 ? (id[i] < 'A' || id[i] > 'Z') : (id[i] < '0' || id[i] > '9')) return false;
    return true;
}

bool is_valid_files_path(std::string_view p) {
    if (p.empty()) return true;
    if (utf8_length(p) > 1024 || p.find('\\') != std::string_view::npos || display_safe(p) != p) return false;
    for (std::size_t i = 0; i <= p.size();) {
        std::size_t j = std::min(p.find('/', i), p.size());
        auto seg = p.substr(i, j - i);
        if (seg.empty() || seg == "." || seg == ".." || seg.size() > 255) return false;
        i = j + 1;
    }
    return true;
}

bool is_valid_request_id(std::string_view id) {
    if (id.empty() || id.size() > kMaxIdLength) return false;
    for (char c : id)
        if (c < 0x21 || c > 0x7E) return false;
    return true;
}

bool is_valid_method_name(std::string_view m) {
    if (m.empty() || m.size() > 128) return false;
    bool segment_start = true;
    for (char c : m) {
        if (c == '.') {
            if (segment_start) return false;
            segment_start = true;
            continue;
        }
        bool lower = c >= 'a' && c <= 'z';
        bool other = (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
        if (segment_start ? !lower : !(lower || other)) return false;
        segment_start = false;
    }
    return !segment_start;
}

bool is_valid_event_name(std::string_view e) {
    if (e.empty() || e.size() > 128 || e.front() == '.' || e.back() == '.') return false;
    for (char c : e)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.')) return false;
    return true;
}

std::optional<int> parse_version_major(std::string_view v) {
    auto dot = v.find('.');
    if (dot == std::string_view::npos || dot == 0 || dot + 1 == v.size() || dot > 4 || v.size() - dot - 1 > 4)
        return std::nullopt;
    int major = 0;
    for (std::size_t i = 0; i < v.size(); ++i) {
        if (i == dot) continue;
        if (v[i] < '0' || v[i] > '9') return std::nullopt;
        if (i < dot) major = major * 10 + (v[i] - '0');
    }
    return major;
}

// ------------------------------------------------------------------ encode

json to_json(const Request& r) {
    json j = envelope_base();
    j["id"] = r.id;
    j["method"] = r.method;
    j["params"] = r.params.is_null() ? json::object() : r.params;
    if (r.deadline_ms) j["deadline_ms"] = *r.deadline_ms;
    if (r.seq) j["seq"] = *r.seq;
    if (r.mac) j["mac"] = *r.mac;
    if (r.idempotency_key) j["idempotency_key"] = *r.idempotency_key;
    return j;
}

json to_json(const Response& r) {
    json j = envelope_base();
    j["id"] = r.id ? json(*r.id) : json(nullptr);
    if (r.ok) {
        j["status"] = "success";
        j["result"] = r.result;
    } else {
        j["status"] = "error";
        j["error"] = to_json(r.error);
    }
    return j;
}

json to_json(const Event& e) {
    json j = envelope_base();
    j["type"] = "event";
    j["event"] = e.event;
    j["event_id"] = e.event_id;
    j["schema"] = e.schema;
    j["ts"] = e.ts;
    j["seq"] = e.seq;
    j["source"] = e.source;
    if (e.correlation_id) j["correlation_id"] = *e.correlation_id;
    j["payload"] = e.payload.is_null() ? json::object() : e.payload;
    return j;
}

// dump(): compact, keys sorted (nlohmann::json uses std::map), invalid UTF-8 replaced
// rather than throwing so a bad string can never crash a peer.
static std::string dump(const json& j) { return j.dump(-1, ' ', false, json::error_handler_t::replace); }

std::string encode(const Request& r) {
    if (!r.mac) return dump(to_json(r));
    // PROTOCOL.md 4.3: "mac" is the last member, after the sorted others.
    Request rest = r;
    rest.mac.reset();
    std::string out = dump(to_json(rest));
    out.pop_back();
    return out + R"(,"mac":)" + dump(json(*r.mac)) + "}";
}
std::string encode(const Response& r) { return dump(to_json(r)); }
std::string encode(const Event& e) { return dump(to_json(e)); }

// ------------------------------------------------------------------ decode

Decoded<json> parse_json(std::string_view text, const Limits& limits) {
    if (text.size() > limits.max_message_bytes)
        return fail<json>(ErrorCode::PayloadTooLarge, "message exceeds size limit");
    bool too_deep = false;
    json::parser_callback_t cb = [&](int depth, json::parse_event_t, json&) {
        if (std::size_t(depth) > limits.max_depth) too_deep = true;
        return !too_deep;
    };
    json j = json::parse(text.begin(), text.end(), cb, /*allow_exceptions=*/false);
    if (too_deep) return fail<json>(ErrorCode::InvalidRequest, "JSON nesting too deep");
    if (j.is_discarded()) return fail<json>(ErrorCode::InvalidRequest, "malformed JSON");
    Decoded<json> d;
    d.value = std::move(j);
    return d;
}

Decoded<Request> request_from_json(const json& j) {
    using D = Decoded<Request>;
    if (!j.is_object()) return fail<Request>(ErrorCode::InvalidRequest, "message must be a JSON object");

    // Recover the id first so that every later error can be correlated.
    std::optional<std::string> id;
    auto idit = j.find("id");
    if (idit != j.end() && idit->is_string() && is_valid_request_id(idit->get<std::string>()))
        id = idit->get<std::string>();

    if (auto err = check_header(j)) return fail<Request>(err->first, err->second, id);
    if (!id) return fail<Request>(ErrorCode::InvalidRequest, "id must be a string of 1..64 printable chars");

    Request r;
    r.id = *id;
    auto m = j.find("method");
    if (m == j.end() || !m->is_string() || !is_valid_method_name(m->get<std::string>()))
        return fail<Request>(ErrorCode::InvalidRequest, "method missing or malformed", id);
    r.method = m->get<std::string>();

    auto p = j.find("params");
    if (p != j.end()) {
        if (!p->is_object()) return fail<Request>(ErrorCode::InvalidRequest, "params must be an object", id);
        r.params = *p;
    }
    auto dl = j.find("deadline_ms");
    if (dl != j.end()) {
        std::uint64_t v;
        if (!get_uint(*dl, v) || v == 0 || v > kMaxDeadlineMs)
            return fail<Request>(ErrorCode::InvalidRequest, "deadline_ms must be an integer in 1..3600000", id);
        r.deadline_ms = std::uint32_t(v);
    }
    auto seq = j.find("seq");
    if (seq != j.end()) {
        std::uint64_t v;
        if (!get_uint(*seq, v) || v == 0)
            return fail<Request>(ErrorCode::InvalidRequest, "seq must be a positive integer", id);
        r.seq = v;
    }
    auto mac = j.find("mac");
    if (mac != j.end()) {
        if (!mac->is_string()) return fail<Request>(ErrorCode::InvalidRequest, "mac must be a string", id);
        r.mac = mac->get<std::string>();
    }
    auto ik = j.find("idempotency_key");
    if (ik != j.end()) {
        if (!ik->is_string() || ik->get<std::string>().empty() || utf8_length(ik->get<std::string>()) > kMaxIdempotencyKey)
            return fail<Request>(ErrorCode::InvalidRequest, "idempotency_key must be a string of 1..128 chars", id);
        r.idempotency_key = ik->get<std::string>();
    }
    D d;
    d.id = id;
    d.value = std::move(r);
    return d;
}

Decoded<Request> decode_request(std::string_view text, const Limits& limits) {
    auto parsed = parse_json(text, limits);
    if (!parsed) return fail<Request>(parsed.error.code, parsed.error.message);
    return request_from_json(*parsed.value);
}

Decoded<Response> response_from_json(const json& j) {
    if (!j.is_object()) return fail<Response>(ErrorCode::ProtocolError, "response must be an object");
    if (auto err = check_header(j)) return fail<Response>(err->first, err->second);
    Response r;
    auto id = j.find("id");
    if (id == j.end() || !(id->is_null() || id->is_string()))
        return fail<Response>(ErrorCode::ProtocolError, "response id must be string or null");
    if (id->is_string()) r.id = id->get<std::string>();
    auto st = j.find("status");
    if (st == j.end() || !st->is_string()) return fail<Response>(ErrorCode::ProtocolError, "status missing");
    if (st->get<std::string>() == "success") {
        auto res = j.find("result");
        if (res == j.end()) return fail<Response>(ErrorCode::ProtocolError, "result missing");
        r.ok = true;
        r.result = *res;
    } else if (st->get<std::string>() == "error") {
        auto e = j.find("error");
        if (e == j.end()) return fail<Response>(ErrorCode::ProtocolError, "error missing");
        auto info = error_info_from_json(*e);
        if (!info) return fail<Response>(ErrorCode::ProtocolError, "error object malformed");
        r.ok = false;
        r.error = std::move(*info);
    } else {
        return fail<Response>(ErrorCode::ProtocolError, "status must be success or error");
    }
    Decoded<Response> d;
    d.id = r.id;
    d.value = std::move(r);
    return d;
}

Decoded<Event> event_from_json(const json& j) {
    if (!j.is_object()) return fail<Event>(ErrorCode::ProtocolError, "event must be an object");
    if (auto err = check_header(j)) return fail<Event>(err->first, err->second);
    auto str = [&](const char* k, std::string& out) {
        auto it = j.find(k);
        if (it == j.end() || !it->is_string()) return false;
        out = it->get<std::string>();
        return true;
    };
    Event e;
    std::string type;
    if (!str("type", type) || type != "event") return fail<Event>(ErrorCode::ProtocolError, "type must be event");
    if (!str("event", e.event) || !is_valid_event_name(e.event))
        return fail<Event>(ErrorCode::ProtocolError, "event name missing or malformed");
    if (!str("event_id", e.event_id) || e.event_id.empty() || !str("schema", e.schema) || !str("ts", e.ts) ||
        !str("source", e.source))
        return fail<Event>(ErrorCode::ProtocolError, "event_id/schema/ts/source missing");
    auto seq = j.find("seq");
    if (seq == j.end() || !get_uint(*seq, e.seq)) return fail<Event>(ErrorCode::ProtocolError, "seq missing");
    auto cid = j.find("correlation_id");
    if (cid != j.end() && !cid->is_null()) {
        if (!cid->is_string()) return fail<Event>(ErrorCode::ProtocolError, "correlation_id must be a string");
        e.correlation_id = cid->get<std::string>();
    }
    auto pl = j.find("payload");
    if (pl == j.end() || !pl->is_object()) return fail<Event>(ErrorCode::ProtocolError, "payload must be an object");
    e.payload = *pl;
    Decoded<Event> d;
    d.value = std::move(e);
    return d;
}

Decoded<ServerMessage> decode_server_message(std::string_view text, const Limits& limits) {
    auto parsed = parse_json(text, limits);
    if (!parsed) return fail<ServerMessage>(ErrorCode::ProtocolError, parsed.error.message);
    const json& j = *parsed.value;
    Decoded<ServerMessage> d;
    // PROTOCOL.md §2: an event iff type == "event"; anything else is a response.
    if (j.is_object() && j.contains("type") && j["type"] == "event") {
        auto e = event_from_json(j);
        if (!e) return fail<ServerMessage>(e.error.code, e.error.message);
        d.value = std::move(*e.value);
    } else {
        auto r = response_from_json(j);
        if (!r) return fail<ServerMessage>(r.error.code, r.error.message);
        d.id = r.id;
        d.value = std::move(*r.value);
    }
    return d;
}

}  // namespace nova::protocol
