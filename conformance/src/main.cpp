// SPDX-License-Identifier: Apache-2.0
// nova-conformance ws://host:port/nova/v1 [options]
#include <cstdio>
#include <fstream>
#include <iostream>
#include <regex>
#include <sstream>
#include <thread>

#include <nlohmann/json.hpp>

#include "conformance.hpp"
#include "nova/protocol/version.hpp"

using namespace nova::conformance;

namespace {

void usage() {
    std::puts(
        "usage: nova-conformance ws://HOST:PORT/nova/v1 [options]\n"
        "  --code CODE         pairing code (when the Bridge uses a known/fixed code)\n"
        "  --code-file PATH    read the code from PATH after auth.pair.begin (polled until --code-timeout-ms);\n"
        "                      the last 6-digit number in the file is used\n"
        "  --code-stdin        read the code from stdin after auth.pair.begin (asked twice: the draft 1.2\n"
        "                      checks pair a second device with READ_FILES, READ_KERNEL_LOG, NOTIFY_CONSOLE,\n"
        "                      READ_DISCOVERY and PAIR_REMOTE_PLAY)\n"
        "  --limits            also run slow/disruptive limit checks (frame size, pipelining, idle timeout,\n"
        "                      rate limit, failed pairing proofs and logins; the last two block\n"
        "                      pairing and logins from this address for ~1 minute)\n"
        "  --revoke-self       revoke the test device at the end (a device may revoke itself without\n"
        "                      ADMIN_OPERATIONS, PROTOCOL.md 4.2)\n"
        "  --json              print a JSON report instead of one line per check\n"
        "  --timeout-ms N      per-request timeout (default 5000)\n"
        "  --job-timeout-ms N  time for a job to finish (default 30000)\n"
        "Exit status: 0 all checks passed or skipped, 1 a check failed, 2 usage error.\n"
        "The run pairs two desktop devices; without --revoke-self they stay paired.");
}

std::optional<std::string> last_code(const std::string& text) {
    static const std::regex re("(^|[^0-9])([0-9]{6})(?![0-9])");
    std::optional<std::string> found;
    for (auto it = std::sregex_iterator(text.begin(), text.end(), re); it != std::sregex_iterator(); ++it)
        found = (*it)[2].str();
    return found;
}

}  // namespace

int main(int argc, char** argv) {
    Options o;
    std::string url, code, code_file;
    bool code_stdin = false, as_json = false;
    long code_timeout_ms = 60000;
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
            if (a == "--code") code = next();
            else if (a == "--code-file") code_file = next();
            else if (a == "--code-stdin") code_stdin = true;
            else if (a == "--code-timeout-ms") code_timeout_ms = std::stol(next());
            else if (a == "--limits") o.limits = true;
            else if (a == "--json") as_json = true;
            else if (a == "--revoke-self") o.revoke_self = true;
            else if (a == "--timeout-ms") o.timeout = std::chrono::milliseconds(std::stol(next()));
            else if (a == "--job-timeout-ms") o.job_timeout = std::chrono::milliseconds(std::stol(next()));
            else if (a == "-h" || a == "--help") { usage(); return 0; }
            else if (!a.empty() && a[0] != '-' && url.empty()) url = a;
            else { std::fprintf(stderr, "unknown argument %s\n", a.c_str()); usage(); return 2; }
        } catch (const std::exception&) {
            std::fprintf(stderr, "invalid value for %s\n", a.c_str());
            return 2;
        }
    }
    if (url.empty()) { usage(); return 2; }
    if (auto err = parse_url(url, o); !err.empty()) { std::fprintf(stderr, "%s\n", err.c_str()); return 2; }
    if (!code.empty() && !last_code(code)) { std::fprintf(stderr, "--code must be 6 digits\n"); return 2; }

    o.get_pairing_code = [&]() -> std::optional<std::string> {
        if (!code.empty()) return code;
        if (code_stdin) {
            std::fprintf(stderr, "Enter the pairing code: ");
            std::string line;
            if (!std::getline(std::cin, line)) return std::nullopt;
            return last_code(line);
        }
        if (!code_file.empty()) {
            // A later pairing (the draft 1.2 checks pair a second device) waits for a new code.
            static std::string previous;
            auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(code_timeout_ms);
            while (std::chrono::steady_clock::now() < deadline) {
                std::ifstream in(code_file);
                std::stringstream ss;
                ss << in.rdbuf();
                if (auto c = last_code(ss.str()); c && *c != previous) return previous = *c;
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
        return std::nullopt;
    };
    if (!as_json)
        o.on_result = [](const CheckResult& r) {
            std::printf("%s %s%s%s\n", to_string(r.status), r.id.c_str(), r.detail.empty() ? "" : ": ", r.detail.c_str());
            std::fflush(stdout);
        };

    auto results = run(o);
    int counts[3] = {0, 0, 0};
    for (const auto& r : results) ++counts[int(r.status)];
    if (as_json) {
        nlohmann::json checks = nlohmann::json::array();
        for (const auto& r : results) checks.push_back({{"id", r.id}, {"status", to_string(r.status)}, {"detail", r.detail}});
        nlohmann::json report = {{"tool", "nova-conformance"},
                                 {"version", NOVA_SDK_VERSION_STRING},
                                 {"protocol", std::string(nova::protocol::kProtocolVersion)},
                                 {"target", url},
                                 {"limits", o.limits},
                                 {"summary", {{"pass", counts[0]}, {"fail", counts[1]}, {"skip", counts[2]}}},
                                 {"checks", checks}};
        std::puts(report.dump(2).c_str());
    } else {
        std::printf("\n%d passed, %d failed, %d skipped\n", counts[0], counts[1], counts[2]);
    }
    return counts[1] > 0 ? 1 : 0;
}
