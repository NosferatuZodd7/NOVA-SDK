// SPDX-License-Identifier: Apache-2.0
// Envelope codec round trips, strict validation, limits, enums and tables.
#include <chrono>
#include <cstring>
#include <fstream>

#include "nova/protocol/envelope.hpp"
#include "nova/protocol/methods.hpp"
#include "nova/protocol/scopes.hpp"
#include "nova/protocol/types.hpp"
#include "nova_test.hpp"

using namespace nova::protocol;
using nlohmann::json;

static std::string req_text(json patch) {
    json j = {{"protocol", "nova.bridge"}, {"version", "1.0"}, {"id", "c-1"}, {"method", "system.getInfo"},
              {"params", json::object()}};
    for (auto it = patch.begin(); it != patch.end(); ++it) {
        if (it.value().is_null()) j.erase(it.key());
        else j[it.key()] = it.value();
    }
    return j.dump();
}

TEST_CASE(request_round_trip) {
    Request r;
    r.id = "c-42";
    r.method = "games.getLibrary";
    r.params = {{"limit", 10}, {"cursor", "abc"}};
    r.deadline_ms = 5000;
    r.seq = 7;
    r.mac = std::string(64, 'a');
    r.idempotency_key = "k1";
    auto text = encode(r);
    // PROTOCOL.md 4.3: "mac" is the last member.
    CHECK(text.size() > 73 && text.substr(text.size() - 73) == R"("mac":")" + std::string(64, 'a') + "\"}");
    auto d = decode_request(text);
    REQUIRE(d);
    CHECK_EQ(d.value->id, "c-42");
    CHECK_EQ(d.value->method, "games.getLibrary");
    CHECK_EQ(d.value->params["limit"].get<int>(), 10);
    CHECK_EQ(*d.value->deadline_ms, 5000u);
    CHECK_EQ(*d.value->seq, 7u);
    CHECK_EQ(*d.value->mac, std::string(64, 'a'));
    CHECK_EQ(*d.value->idempotency_key, "k1");
    CHECK_EQ(encode(*d.value), text);
}

TEST_CASE(response_and_event_round_trip) {
    auto ok = Response::success("c-1", json{{"x", 1}});
    auto d = decode_server_message(encode(ok));
    REQUIRE(d);
    auto* resp = std::get_if<Response>(&*d.value);
    REQUIRE(resp);
    CHECK(resp->ok);
    CHECK_EQ(*resp->id, "c-1");
    CHECK_EQ(resp->result["x"].get<int>(), 1);

    auto err = Response::failure(std::nullopt, ErrorInfo::make(ErrorCode::RateLimited, "slow down",
                                                               json{{"retry_after_ms", 50}}));
    auto text = encode(err);
    CHECK(text.find("\"id\":null") != std::string::npos);
    auto d2 = decode_server_message(text);
    REQUIRE(d2);
    auto* r2 = std::get_if<Response>(&*d2.value);
    REQUIRE(r2);
    CHECK(!r2->ok);
    CHECK(!r2->id);
    CHECK(r2->error.code == ErrorCode::RateLimited);
    CHECK(r2->error.retryable);
    CHECK_EQ(r2->error.details["retry_after_ms"].get<int>(), 50);

    Event e;
    e.event = "job.progress";
    e.event_id = "e-1";
    e.ts = format_timestamp(0);
    e.seq = 118;
    e.correlation_id = "job-9";
    e.payload = {{"progress", 0.5}};
    auto d3 = decode_server_message(encode(e));
    REQUIRE(d3);
    auto* ev = std::get_if<Event>(&*d3.value);
    REQUIRE(ev);
    CHECK_EQ(ev->event, "job.progress");
    CHECK_EQ(ev->seq, 118u);
    CHECK_EQ(*ev->correlation_id, "job-9");
    CHECK_EQ(ev->ts, "1970-01-01T00:00:00.000Z");
}

TEST_CASE(unknown_error_code_is_forward_compatible) {
    json j = {{"protocol", "nova.bridge"}, {"version", "1.3"}, {"id", "c-1"}, {"status", "error"},
              {"error", {{"code", "SOME_FUTURE_CODE"}, {"message", "m"}, {"retryable", true}}}};
    auto d = decode_server_message(j.dump());
    REQUIRE(d);
    auto& r = std::get<Response>(*d.value);
    CHECK(r.error.code == ErrorCode::Unknown);
    CHECK(r.error.retryable);
}

TEST_CASE(request_validation_failures) {
    auto expect = [](const std::string& text, ErrorCode code, bool id_recovered) {
        auto d = decode_request(text);
        CHECK(!d);
        CHECK_EQ(to_string(d.error.code), to_string(code));
        CHECK_EQ(d.id.has_value(), id_recovered);
    };
    expect("{not json", ErrorCode::InvalidRequest, false);
    expect("[1,2]", ErrorCode::InvalidRequest, false);
    expect(req_text({{"protocol", "other"}}), ErrorCode::InvalidRequest, true);
    expect(req_text({{"version", "2.0"}}), ErrorCode::UnsupportedVersion, true);
    expect(req_text({{"version", "1"}}), ErrorCode::InvalidRequest, true);
    expect(req_text({{"version", 1.0}}), ErrorCode::InvalidRequest, true);
    expect(req_text({{"id", nullptr}}), ErrorCode::InvalidRequest, false);
    expect(req_text({{"id", ""}}), ErrorCode::InvalidRequest, false);
    expect(req_text({{"id", std::string(65, 'x')}}), ErrorCode::InvalidRequest, false);
    expect(req_text({{"id", 5}}), ErrorCode::InvalidRequest, false);
    expect(req_text({{"method", "System.getInfo"}}), ErrorCode::InvalidRequest, true);
    expect(req_text({{"method", "system..x"}}), ErrorCode::InvalidRequest, true);
    expect(req_text({{"method", nullptr}}), ErrorCode::InvalidRequest, true);
    expect(req_text({{"params", json::array()}}), ErrorCode::InvalidRequest, true);
    expect(req_text({{"deadline_ms", 0}}), ErrorCode::InvalidRequest, true);
    expect(req_text({{"deadline_ms", -5}}), ErrorCode::InvalidRequest, true);
    expect(req_text({{"deadline_ms", 1.5}}), ErrorCode::InvalidRequest, true);
    expect(req_text({{"deadline_ms", 3600001}}), ErrorCode::InvalidRequest, true);
    expect(req_text({{"seq", 0}}), ErrorCode::InvalidRequest, true);
    expect(req_text({{"seq", "1"}}), ErrorCode::InvalidRequest, true);
    expect(req_text({{"mac", 5}}), ErrorCode::InvalidRequest, true);
    expect(req_text({{"idempotency_key", ""}}), ErrorCode::InvalidRequest, true);
    // Params omitted is fine; unknown fields are ignored (§9).
    CHECK(decode_request(req_text({{"params", nullptr}, {"future_field", 1}})));
    CHECK(decode_request(req_text({{"version", "1.7"}})));
}

TEST_CASE(size_and_depth_limits) {
    std::string big = req_text({{"params", {{"blob", std::string(kMaxMessageBytes, 'x')}}}});
    auto d = decode_request(big);
    CHECK(!d);
    CHECK(d.error.code == ErrorCode::PayloadTooLarge);

    Limits small;
    small.max_message_bytes = 64;
    CHECK(decode_request(req_text({}), small).error.code == ErrorCode::PayloadTooLarge);

    json deep = json::object();
    for (int i = 0; i < 40; ++i) deep = json{{"a", deep}};
    auto d2 = decode_request(req_text({{"params", deep}}));
    CHECK(!d2);
    CHECK(d2.error.code == ErrorCode::InvalidRequest);
    json ok_depth = json::object();
    for (int i = 0; i < 10; ++i) ok_depth = json{{"a", ok_depth}};
    CHECK(decode_request(req_text({{"params", ok_depth}})));
}

TEST_CASE(server_message_validation) {
    CHECK(!decode_server_message("{}"));
    CHECK(!decode_server_message(R"({"protocol":"nova.bridge","version":"1.0","id":"x","status":"maybe"})"));
    CHECK(!decode_server_message(R"({"protocol":"nova.bridge","version":"1.0","id":"x","status":"success"})"));
    CHECK(!decode_server_message(
        R"({"protocol":"nova.bridge","version":"1.0","type":"event","event":"Bad Name","event_id":"e","schema":"1.0","ts":"t","seq":1,"source":"nova","payload":{}})"));
    CHECK(!decode_server_message(
        R"({"protocol":"nova.bridge","version":"1.0","type":"event","event":"hello","event_id":"e","schema":"1.0","ts":"t","seq":1,"source":"nova","payload":[]})"));
    CHECK(decode_server_message(
        R"({"protocol":"nova.bridge","version":"1.0","type":"event","event":"hello","event_id":"e","schema":"1.0","ts":"t","seq":1,"source":"nova","payload":{}})"));
    // games.getActive may return null as result.
    CHECK(decode_server_message(R"({"protocol":"nova.bridge","version":"1.0","id":"x","status":"success","result":null})"));
}

TEST_CASE(error_codes_stable) {
    const char* names[] = {"INVALID_REQUEST", "UNSUPPORTED_VERSION", "METHOD_NOT_FOUND", "UNAUTHENTICATED",
                           "PERMISSION_DENIED", "CAPABILITY_UNSUPPORTED", "CAPABILITY_UNAVAILABLE", "NOT_FOUND",
                           "CONFLICT", "RATE_LIMITED", "PAYLOAD_TOO_LARGE", "DEADLINE_EXCEEDED", "BACKEND_ERROR",
                           "INTERNAL", "REPLAY_DETECTED", "SESSION_EXPIRED"};
    for (int i = 0; i < 16; ++i) {
        auto c = error_code_from_string(names[i]);
        REQUIRE(c.has_value());
        CHECK_EQ(int(*c), i + 1);
        CHECK_EQ(to_string(*c), std::string(names[i]));
    }
    CHECK(!error_code_from_string("TRANSPORT_ERROR").has_value());
    CHECK(!error_code_from_string("nope").has_value());
    CHECK(default_retryable(ErrorCode::CapabilityUnavailable));
    CHECK(default_retryable(ErrorCode::RateLimited));
    CHECK(!default_retryable(ErrorCode::PermissionDenied));
    CHECK(!default_retryable(ErrorCode::SessionExpired));
}

TEST_CASE(scopes_and_defaults) {
    auto tv = default_scopes(ClientKind::Tv);
    CHECK_EQ(tv.to_strings().size(), 5u);
    CHECK(tv.has(Scope::MediaStream));
    CHECK(!tv.has(Scope::MediaExport));
    auto desk = default_scopes(ClientKind::Desktop);
    CHECK(desk.contains(tv));
    CHECK(desk.has(Scope::ManageJobs) && desk.has(Scope::ManageProfiles) && desk.has(Scope::MediaExport));
    CHECK(!desk.has(Scope::ManagePlugins) && !desk.has(Scope::AdminOperations));
    CHECK(desk.intersect(privileged_scopes()).empty());
    auto parsed = ScopeSet::from_strings({"READ_SYSTEM", "ADMIN_OPERATIONS"});
    REQUIRE(parsed.has_value());
    CHECK(parsed->has(Scope::AdminOperations));
    CHECK(!ScopeSet::from_strings({"READ_EVERYTHING"}).has_value());
    CHECK(client_kind_from_string("tv") == ClientKind::Tv);
    CHECK(!client_kind_from_string("phone").has_value());
}

// Draft 1.2 (PROTOCOL.md 10): READ_FILES is opt-in, READ_KERNEL_LOG privileged; neither is a default.
TEST_CASE(draft_1_2_scopes_and_paths) {
    for (auto kind : {ClientKind::Tv, ClientKind::Desktop}) {
        CHECK(!default_scopes(kind).has(Scope::ReadFiles));
        CHECK(!default_scopes(kind).has(Scope::ReadKernelLog));
    }
    CHECK(opt_in_scopes() == (ScopeSet{Scope::ReadFiles, Scope::NotifyConsole, Scope::ReadDiscovery}));
    CHECK(privileged_scopes().has(Scope::ReadKernelLog) && !privileged_scopes().has(Scope::ReadFiles));
    CHECK(ScopeSet::from_strings({"READ_FILES", "READ_KERNEL_LOG"})->bits() == ((1u << 10) | (1u << 11)));
    CHECK(*find_method("klog.read")->scope == Scope::ReadKernelLog);
    CHECK_EQ(find_method("files.list")->capability, "files.read");
    for (const char* ok : {"", "a", "a/b.txt", ".hidden/x", "\xc3\xa9t\xc3\xa9"}) CHECK(is_valid_files_path(ok));
    for (const char* bad : {"/a", "a/", "a//b", "..", "a/../b", "./a", "a/.", "a\\b", "a\x01" "b", "a\xe2\x80\xae" "b"})
        CHECK(!is_valid_files_path(bad));
    CHECK(!is_valid_files_path(std::string(256, 'x')));
    CHECK(is_valid_files_path(std::string(255, 'x')));
}

// Draft 1.2 (PROTOCOL.md 10.3): NOTIFY_CONSOLE is opt-in; the shown text follows protocol/testvectors/notice-v1.json.
TEST_CASE(draft_1_2_console_notify) {
    for (auto kind : {ClientKind::Tv, ClientKind::Desktop}) CHECK(!default_scopes(kind).has(Scope::NotifyConsole));
    CHECK(opt_in_scopes().has(Scope::NotifyConsole) && !privileged_scopes().has(Scope::NotifyConsole));
    CHECK(ScopeSet::from_strings({"NOTIFY_CONSOLE"})->bits() == (1u << 12));
    CHECK(*find_method("console.notify")->scope == Scope::NotifyConsole);
    CHECK_EQ(find_method("console.notify")->capability, "console.notify");
    std::ifstream in(std::string(NOVA_TESTVECTORS_DIR) + "/notice-v1.json");
    json v = json::parse(in, nullptr, false);
    CHECK(v.is_object() && v["max_text_code_points"] == kMaxNoticeLength && !v["cases"].empty());
    for (const auto& c : v["cases"]) {
        auto got = notice_text(c["client_name"].get<std::string>(), c["text"].get<std::string>());
        if (c["shown"].is_null()) CHECK(!got.has_value());
        else CHECK(got && *got == c["shown"].get<std::string>());
    }
    for (const char* bad : {"\xff", "ok\xc3", "\xed\xa0\x80", "\xc0\xaf"}) CHECK(!notice_text("app", bad).has_value());  // not UTF-8
}

// Draft 1.2 (PROTOCOL.md 10.5): READ_DISCOVERY is opt-in; values follow protocol/testvectors/redact-v1.json.
TEST_CASE(draft_1_2_discovery_probe) {
    for (auto kind : {ClientKind::Tv, ClientKind::Desktop}) CHECK(!default_scopes(kind).has(Scope::ReadDiscovery));
    CHECK(opt_in_scopes().has(Scope::ReadDiscovery) && !privileged_scopes().has(Scope::ReadDiscovery));
    CHECK(ScopeSet::from_strings({"READ_DISCOVERY"})->bits() == (1u << 13));
    CHECK(*find_method("discovery.probe")->scope == Scope::ReadDiscovery);
    CHECK_EQ(find_method("discovery.probe")->capability, "discovery.probe");
    CHECK(is_valid_title_id("CUSA12345") && is_valid_title_id("PPSA01234"));
    CHECK(!is_valid_title_id("cusa12345") && !is_valid_title_id("CUSA1234") && !is_valid_title_id("CUSA123456"));
    CHECK(std::size(kDiscoveryKeys) == 14);
    std::ifstream in(std::string(NOVA_TESTVECTORS_DIR) + "/redact-v1.json");
    json v = json::parse(in, nullptr, false);
    CHECK(v.is_object() && v["max_input_code_points"] == kMaxEvidenceInput && v["max_output_code_points"] == kMaxEvidenceLength);
    CHECK(v["cases"].size() > 20);
    for (const auto& c : v["cases"]) {
        std::string raw;
        if (c.contains("raw_hex"))
            for (std::size_t i = 0; i + 1 < c["raw_hex"].get<std::string>().size(); i += 2)
                raw.push_back(static_cast<char>(std::stoi(c["raw_hex"].get<std::string>().substr(i, 2), nullptr, 16)));
        else
            raw = c["raw"].get<std::string>();
        auto got = redact_evidence(raw);
        if (c["redacted"].is_null()) CHECK(!got.has_value());
        else CHECK(got && *got == c["redacted"].get<std::string>());
        if (got) CHECK(redact_evidence(*got) == got);  // a redacted value is left as it is
    }
    // Linear scanner (no regex engine): adversarial inputs of the maximum size stay fast.
    const auto t0 = std::chrono::steady_clock::now();
    // 20 rounds: a backtracking engine takes seconds per input here; this has headroom under sanitizers.
    for (int k = 0; k < 20; ++k)
        for (const char* piece : {"1.2:", ":a", "ab:", "a.", "a1", "0a-", " /"}) {
            std::string big;
            while (big.size() + std::strlen(piece) <= kMaxEvidenceInput) big += piece;
            CHECK(redact_evidence(big).has_value());
        }
    CHECK(!redact_evidence(std::string(64 * 1024, '1')).has_value());  // over the input limit: withheld at once
    CHECK_EQ(redact_log_line("link up from 192.0.2.5"), "link up from <ipv4>");  // klog.read (PROTOCOL.md 10.2)
    CHECK_EQ(redact_log_line(std::string(1025, 'x')), "<withheld>");
    CHECK_EQ(redact_log_line("a\xff"), "<withheld>");
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5));
}

// Draft 1.2 (PROTOCOL.md 10.8): PAIR_REMOTE_PLAY is privileged; the account id as a Remote Play client sends it.
TEST_CASE(draft_1_2_remote_play) {
    for (auto kind : {ClientKind::Tv, ClientKind::Desktop}) CHECK(!default_scopes(kind).has(Scope::PairRemotePlay));
    CHECK(privileged_scopes().has(Scope::PairRemotePlay) && !opt_in_scopes().has(Scope::PairRemotePlay));
    CHECK(ScopeSet::from_strings({"PAIR_REMOTE_PLAY"})->bits() == (1u << 14));
    for (const char* m : {"remoteplay.users", "remoteplay.register.begin", "remoteplay.register.end"}) {
        CHECK(*find_method(m)->scope == Scope::PairRemotePlay);
        CHECK(!find_method(m)->allowed_before_login);
    }
    CHECK_EQ(find_method("remoteplay.users")->capability, "remoteplay.users");
    CHECK_EQ(find_method("remoteplay.register.begin")->capability, "remoteplay.register");
    CHECK_EQ(find_method("remoteplay.register.end")->capability, "remoteplay.register");
    CHECK_EQ(encode_account_id(1).value_or(""), "AQAAAAAAAAA=");  // the lowest byte first
    CHECK_EQ(encode_account_id(0x0807060504030201u).value_or(""), "AQIDBAUGBwg=");
    CHECK_EQ(encode_account_id(~std::uint64_t(0)).value_or(""), "//////////8=");
    CHECK(!encode_account_id(0));
    for (const char* ok : {"AQAAAAAAAAA=", "AQIDBAUGBwg=", "//////////8="}) CHECK(is_valid_account_id(ok));
    for (const char* bad : {"", "AAAAAAAAAAA=", "AQIDBAUGBwh=", "AQIDBAUGBwg", "AQIDBAUGBwgJ", "AQIDBAUGBw==", "_/////////8=", "578437695752307201"})
        CHECK(!is_valid_account_id(bad));
    CHECK(is_valid_remoteplay_pin("00000000") && is_valid_remoteplay_pin("12345678"));
    for (const char* bad : {"", "1234567", "123456789", "1234 678", "1234567a"}) CHECK(!is_valid_remoteplay_pin(bad));
}

// Draft 1.2 (PROTOCOL.md 10.6): a scope every default pairing has; a closed list of names, never a path.
TEST_CASE(draft_1_2_storage_space) {
    for (auto kind : {ClientKind::Tv, ClientKind::Desktop}) CHECK(default_scopes(kind).has(Scope::ReadTelemetry));
    CHECK(*find_method("storage.getSpace")->scope == Scope::ReadTelemetry);
    CHECK_EQ(find_method("storage.getSpace")->capability, "storage.space");
    CHECK(!find_method("storage.getSpace")->allowed_before_login);
    CHECK(std::size(kDiskNames) == 10);
    for (auto name : kDiskNames) CHECK(is_valid_disk_name(name));
    for (std::string_view bad : {std::string_view(""), std::string_view("/user"), std::string_view("/mnt/usb0"), std::string_view("usb"),
                                 std::string_view("usb8"), std::string_view("usb00"), std::string_view("USB0"), std::string_view("internal "),
                                 std::string_view("internal\0", 9), std::string_view("m2")})
        CHECK(!is_valid_disk_name(bad));
}

TEST_CASE(capability_and_job_json) {
    Capability c;
    c.id = "telemetry.metrics";
    c.supported = c.available = c.granted = true;
    c.permission_required = Scope::ReadTelemetry;
    c.provider = "nova";
    c.platforms = {"ps4"};
    auto j = to_json(c);
    CHECK_EQ(j["permission_required"].get<std::string>(), "READ_TELEMETRY");
    CHECK(!j.contains("deprecated"));
    auto back = capability_from_json(j);
    REQUIRE(back.has_value());
    CHECK(back->usable());
    CHECK(back->platforms == c.platforms);
    j["permission_required"] = nullptr;
    CHECK(!capability_from_json(j)->permission_required.has_value());
    CHECK(!needs_unknown_scope(j));
    j["permission_required"] = "NOPE";
    CHECK(!capability_from_json(j).has_value());
    CHECK(needs_unknown_scope(j));  // PROTOCOL.md 9: skipped, not malformed
    j["supported"] = "yes";
    CHECK(!needs_unknown_scope(j));  // malformed whatever its scope

    Job job;
    job.job_id = "job-1";
    job.kind = "diagnostics.report";
    job.state = JobState::Failed;
    job.progress = 0.5;
    job.phase = "collect";
    job.created_at = job.updated_at = now_timestamp();
    job.error = ErrorInfo::make(ErrorCode::BackendError, "disk");
    auto jb = job_from_json(to_json(job));
    REQUIRE(jb.has_value());
    CHECK(jb->state == JobState::Failed);
    CHECK(jb->error->code == ErrorCode::BackendError);
    auto bad = to_json(job);
    bad["progress"] = 1.5;
    CHECK(!job_from_json(bad).has_value());
    bad["progress"] = 0.1;
    bad["state"] = "paused";
    CHECK(!job_from_json(bad).has_value());
    CHECK_EQ(job_event_name(JobState::Running, true), "job.progress");
    CHECK_EQ(job_event_name(JobState::Cancelled, false), "job.cancelled");
}

TEST_CASE(method_table_and_patterns) {
    auto* m = find_method("plugins.setEnabled");
    REQUIRE(m);
    CHECK(*m->scope == Scope::ManagePlugins);
    CHECK(m->returns_job);
    CHECK(find_method("system.getInfo")->allowed_before_login);
    CHECK(!find_method("system.getStatus")->allowed_before_login);
    CHECK(find_method("shell.exec") == nullptr);
    for (const auto& mi : all_methods()) CHECK(is_valid_method_name(mi.name));
    for (auto e : all_event_names()) CHECK(is_valid_event_name(e));
    CHECK(event_pattern_matches("job.*", "job.progress"));
    CHECK(!event_pattern_matches("job.*", "jobs.progress"));
    CHECK(!event_pattern_matches("job.*", "job"));
    CHECK(event_pattern_matches("*", "hello"));
    CHECK(event_pattern_matches("game.started", "game.started"));
    CHECK(!event_pattern_matches("game.started", "game.exited"));
    CHECK(is_valid_event_pattern("system.*"));
    CHECK(!is_valid_event_pattern("*.x"));
    CHECK(!is_valid_event_pattern("a*"));
    CHECK(!is_valid_event_pattern(""));
}

TEST_CASE(timestamps) {
    CHECK_EQ(format_timestamp(0), "1970-01-01T00:00:00.000Z");
    CHECK_EQ(format_timestamp(1796983200123LL), "2026-12-11T10:00:00.123Z");
    CHECK_EQ(format_timestamp(951782400000LL), "2000-02-29T00:00:00.000Z");
    CHECK_EQ(now_timestamp().size(), 24u);
}
TEST_CASE(code_point_lengths_and_display_safe_text) {
    CHECK_EQ(utf8_length("abc"), 3u);
    CHECK_EQ(utf8_length("Televis\xc3\xa3o"), 9u);  // 10 bytes, 9 code points
    CHECK_EQ(utf8_length("\xf0\x9f\x93\xba"), 1u);   // one emoji, 4 bytes
    std::string key;
    for (int i = 0; i < 128; ++i) key += "\xc3\xa3";  // 128 code points, 256 bytes: within the limit
    json r = {{"protocol", "nova.bridge"}, {"version", "1.0"}, {"id", "k"}, {"method", "jobs.list"}, {"idempotency_key", key}};
    CHECK(request_from_json(r).value.has_value());
    r["idempotency_key"] = key + "a";
    CHECK(!request_from_json(r).value.has_value());
    // Controls, DEL, C1 and bidi formatting characters go; printable text, accents and emoji stay.
    CHECK_EQ(display_safe("TV\x1b[2K\rforged\x7f\xc2\x9b"), "TV[2Kforged");
    CHECK_EQ(display_safe("a\xe2\x80\xae" "b\xe2\x81\xa6" "c\xe2\x80\x8f" "d"), "abcd");  // U+202E, U+2066, U+200F
    CHECK_EQ(display_safe("Sala \xc3\xa3 \xf0\x9f\x93\xba"), "Sala \xc3\xa3 \xf0\x9f\x93\xba");
}

TEST_CASE(only_type_event_is_an_event) {
    auto m = decode_server_message(R"({"protocol":"nova.bridge","version":"1.0","type":"response","id":"x","status":"success","result":{}})");
    REQUIRE(m.value.has_value());
    CHECK(std::holds_alternative<Response>(*m.value));
}

NOVA_TEST_MAIN()
