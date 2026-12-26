// SPDX-License-Identifier: Apache-2.0
// nova-mock-bridge: run the mock Bridge over WebSocket for app development.
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>

#include "nova/mock_bridge.hpp"
#include "nova/protocol/scopes.hpp"

#ifndef NOVA_DEFAULT_FIXTURES_DIR
#define NOVA_DEFAULT_FIXTURES_DIR "fixtures"
#endif

namespace {
std::atomic<bool> g_stop{false};
void on_signal(int) { g_stop = true; }

void usage() {
    std::puts(
        "Usage: nova-mock-bridge [options]\n"
        "  --host ADDR            bind address (default 127.0.0.1; use 0.0.0.0 for LAN, trusted networks only)\n"
        "  --port N               port (default 7710, 0 = ephemeral)\n"
        "  --fixtures DIR         fixture directory (default: " NOVA_DEFAULT_FIXTURES_DIR ")\n"
        "  --pairing-code CODE    fixed 6-digit pairing code (default: random per pairing, printed)\n"
        "  --approve-privileged   grant MANAGE_PLUGINS/ADMIN_OPERATIONS/READ_KERNEL_LOG/PAIR_REMOTE_PLAY when\n"
        "                         requested at pairing\n"
        "  --screen-approval      draft 1.2: privileged scopes approved by entering a code shown on the\n"
        "                         simulated screen (printed as SIMULATED SCREEN), never on the output\n"
        "  --output-closed        draft 1.2: the output takes no code (as when the payload loader's connection\n"
        "                         is closed): every code is on the simulated screen\n"
        "  --provision-device KIND  pre-create a tv|desktop device and print its credentials as JSON\n"
        "  --job-step-ms N        job progress interval (default 500)\n"
        "  --no-rate-limits       disable request/login rate limits\n"
        "  --session-ttl-ms N     session lifetime (default 3600000; short values test expiry)\n"
        "  --max-connections N    concurrent connections before HTTP 503 (default 32, 8..64)\n"
        "  --with-unavailable-sample  report telemetry.metrics as unsupported and games.library as\n"
        "                         unavailable (to test CAPABILITY_UNSUPPORTED/UNAVAILABLE handling), and add\n"
        "                         a capability that needs a made-up scope (clients skip it)\n"
        "  --quiet                no log lines\n"
        "This is a development mock. It does not talk to any console.");
}
}  // namespace

int main(int argc, char** argv) {
    nova::mock::MockBridgeConfig cfg;
    cfg.fixtures_dir = NOVA_DEFAULT_FIXTURES_DIR;
    cfg.job_step_interval = std::chrono::milliseconds(500);
    std::string host = "127.0.0.1";
    long port = 7710;
    std::string provision;
    bool quiet = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "missing value for %s\n", a.c_str());
                std::exit(2);
            }
            return argv[++i];
        };
        try {
            if (a == "--host") host = next();
            else if (a == "--port") port = std::stol(next());
            else if (a == "--fixtures") cfg.fixtures_dir = next();
            else if (a == "--pairing-code") cfg.pairing_code = next();
            else if (a == "--approve-privileged") cfg.approve_privileged_scopes = true;
            else if (a == "--screen-approval") cfg.screen_approval = true;
            else if (a == "--output-closed") cfg.output_closed = true;
            else if (a == "--provision-device") provision = next();
            else if (a == "--job-step-ms") cfg.job_step_interval = std::chrono::milliseconds(std::stol(next()));
            else if (a == "--no-rate-limits") cfg.rate_limits = false;
            else if (a == "--session-ttl-ms") cfg.session_ttl = std::chrono::milliseconds(std::stol(next()));
            else if (a == "--max-connections") cfg.max_connections = std::stoul(next());
            else if (a == "--with-unavailable-sample") cfg.unavailable_sample = true;
            else if (a == "--quiet") quiet = true;
            else if (a == "-h" || a == "--help") { usage(); return 0; }
            else { std::fprintf(stderr, "unknown option %s\n", a.c_str()); usage(); return 2; }
        } catch (const std::exception&) {
            std::fprintf(stderr, "invalid value for %s\n", a.c_str());
            return 2;
        }
    }
    if (port < 0 || port > 65535) { std::fprintf(stderr, "invalid port\n"); return 2; }
    if (cfg.session_ttl.count() < 1 || cfg.max_connections < 8 || cfg.max_connections > 64) { std::fprintf(stderr, "invalid limit\n"); return 2; }
    if (!quiet) cfg.log = [](const std::string& line) { std::fprintf(stderr, "[mock-bridge] %s\n", line.c_str()); };
    // The mock's local output channel (PROTOCOL.md 4.2) is stdout.
    cfg.on_pairing_code = [](const std::string& code, const std::string& client) {
        std::printf("PAIRING CODE for \"%s\": %s\n", client.c_str(), code.c_str());
        std::fflush(stdout);
    };
    // Draft 1.2: what a console would show on its screen (run_with_bridge.py reads the code from either line).
    cfg.on_screen_code = [](const std::string& code, const std::string& client, const std::vector<std::string>& scopes) {
        std::string s;
        for (const auto& n : scopes) s += (s.empty() ? "" : ", ") + n;
        if (!s.empty()) s = "approve " + s + " ";
        std::printf("SIMULATED SCREEN: %sfor \"%s\": PAIRING CODE %s\n", s.c_str(), client.c_str(), code.c_str());
        std::fflush(stdout);
    };
    cfg.on_notice = [](const std::string& shown) {
        std::printf("SIMULATED SCREEN: %s\n", shown.c_str());
        std::fflush(stdout);
    };

    try {
        nova::mock::MockBridge bridge(cfg);
        if (!provision.empty()) {
            auto kind = nova::protocol::client_kind_from_string(provision);
            if (!kind) { std::fprintf(stderr, "--provision-device expects tv or desktop\n"); return 2; }
            auto creds = bridge.add_device("provisioned-" + provision, *kind, nova::protocol::default_scopes(*kind));
            std::printf("{\"device_id\":\"%s\",\"device_secret\":\"%s\"}\n", creds.device_id.c_str(),
                        creds.device_secret.c_str());
            std::fflush(stdout);
        }
        auto bound = bridge.listen(host, std::uint16_t(port));
        if (!bound) {
            std::fprintf(stderr, "listen failed: %s\n", bound.error().message.c_str());
            return 1;
        }
        std::printf("nova-mock-bridge listening on ws://%s:%u/nova/v1\n", host.c_str(), unsigned(*bound));
        std::fflush(stdout);
        std::signal(SIGINT, on_signal);
        std::signal(SIGTERM, on_signal);
        while (!g_stop) std::this_thread::sleep_for(std::chrono::milliseconds(200));
        bridge.stop();
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
    return 0;
}
