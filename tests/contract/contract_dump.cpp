// SPDX-License-Identifier: Apache-2.0
// Runs a client <-> mock Bridge scenario and records every message on the wire
// (both directions) as JSON lines: {"schema": "<name>", "message": {...}}.
// validate.py then checks each line against protocol/schemas/<name>.schema.json.
#include <fstream>
#include <iostream>
#include <mutex>
#include <thread>

#include "nova/client.hpp"
#include "nova/mock_bridge.hpp"
#include "nova/protocol.hpp"

using namespace nova;
using nlohmann::json;
using namespace std::chrono_literals;

namespace {

std::mutex g_mu;
std::ofstream g_out;

void emit(const std::string& schema, const json& msg) {
    std::lock_guard<std::mutex> lock(g_mu);
    g_out << json{{"schema", schema}, {"message", msg}}.dump() << "\n";
}

void classify_server(const std::string& text) {
    json j = json::parse(text);
    if (j.value("type", "") == "event") {
        emit(j["event"] == "hello" ? "handshake" : "event", j);
        return;
    }
    emit("response", j);
    if (j.value("status", "") != "success" || !j["result"].is_object()) return;
    const json& r = j["result"];
    if (r.contains("capabilities")) emit("capability-manifest", json{{"capabilities", r["capabilities"]}});
    if (r.contains("job_id")) emit("job", r);
    if (r.contains("jobs"))
        for (const auto& job : r["jobs"]) emit("job", job);
}

class Recording final : public ITransport {
public:
    explicit Recording(std::unique_ptr<ITransport> inner) : inner_(std::move(inner)) {}
    Result<void> connect(const Endpoint& e, std::chrono::milliseconds t) override { return inner_->connect(e, t); }
    bool send(const std::string& text) override {
        auto j = json::parse(text, nullptr, false);
        if (!j.is_discarded()) emit("request", j);
        return inner_->send(text);
    }
    RecvStatus receive(std::string& out, std::chrono::milliseconds t) override {
        auto st = inner_->receive(out, t);
        if (st == RecvStatus::Message) classify_server(out);
        return st;
    }
    void close() override { inner_->close(); }

private:
    std::unique_ptr<ITransport> inner_;
};

template <typename T>
T must(Future<T> f, const char* what) {
    auto r = f.get();
    if (!r) throw std::runtime_error(std::string(what) + ": " + r.error().message);
    return std::move(r).value();
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 3) {
        std::cerr << "usage: contract_dump <fixtures-dir> <out.jsonl>\n";
        return 2;
    }
    g_out.open(argv[2]);
    // validate.py checks that params.schema.json covers exactly these methods.
    json methods = json::array();
    for (const auto& m : protocol::all_methods()) methods.push_back(std::string(m.name));
    emit("method-list", methods);
    mock::MockBridgeConfig cfg;
    cfg.fixtures_dir = argv[1];
    cfg.pairing_code = "123123";
    cfg.job_step_interval = 10ms;
    cfg.job_steps = 2;
    cfg.approve_privileged_scopes = true;  // console user approves MANAGE_PLUGINS
    cfg.rate_limits = false;               // every method once is past the burst of 40 on a fast machine
    mock::MockBridge bridge(cfg);
    ConnectionOptions opts;
    opts.transport_factory = [&] { return std::make_unique<Recording>(bridge.make_transport()); };
    try {
        Client c;
        if (!c.connect(opts)) throw std::runtime_error("connect");
        must(c.system().get_info(), "getInfo pre-login");
        (void)c.system().get_status().get();  // UNAUTHENTICATED error response
        auto ticket = must(c.pair_begin("contract", ClientKind::Desktop,
                                        protocol::default_scopes(ClientKind::Desktop)
                                            .unite(protocol::privileged_scopes())
                                            .unite(protocol::opt_in_scopes())),
                           "pair_begin");
        (void)c.pair_complete(ticket, "999999").get();
        auto paired = must(c.pair_complete(ticket, "123123"), "pair_complete");
        must(c.login(paired.credentials), "login");
        must(c.subscribe({"*"}, [](const EventMessage&) {}), "subscribe");
        must(c.system().get_info(), "getInfo");
        must(c.system().get_status(), "getStatus");
        must(c.system().get_capabilities(), "getCapabilities");
        must(c.system().get_health(), "getHealth");
        must(c.games().get_active(), "games.getActive");
        must(c.games().get_library({std::nullopt, 2}), "games.getLibrary");
        must(c.sessions().list(), "sessions.list");
        must(c.plugins().list(), "plugins.list");
        must(c.telemetry().get_metrics(), "telemetry");
        must(c.profiles().list(), "profiles");
        must(c.diagnostics().get_logs(), "logs");
        must(c.notifications().list(), "notifications");
        CallOptions idem;
        idem.idempotency_key = "contract-1";
        auto job = must(c.diagnostics().get_report(idem), "getReport");
        auto j2 = must(c.plugins().set_enabled("sample.broken", true), "setEnabled");
        auto j3 = must(c.plugins().set_enabled("sample.logger", true), "setEnabled");
        must(c.jobs().cancel(j3.job_id), "cancel");
        for (int i = 0; i < 200; ++i) {
            auto a = must(c.jobs().get(job.job_id), "jobs.get");
            auto b = must(c.jobs().get(j2.job_id), "jobs.get");
            if (protocol::is_terminal(a.state) && protocol::is_terminal(b.state)) break;
            std::this_thread::sleep_for(10ms);
        }
        must(c.jobs().list(), "jobs.list");
        // Draft 1.2 (PROTOCOL.md 10).
        for (auto [m, p] : {std::pair<const char*, json>{"files.roots", json::object()},
                            {"files.list", {{"root", "usb0"}, {"path", "music"}, {"limit", 2}}},
                            {"files.stat", {{"root", "usb0"}, {"path", "readme.txt"}}},
                            {"klog.read", {{"limit", 2}}},
                            {"console.notify", {{"text", "contract"}}},
                            {"discovery.probe", json::object()},
                            {"storage.getSpace", {{"disk", "internal"}}},
                            {"remoteplay.users", json::object()},
                            {"remoteplay.register.begin", json::object()},
                            {"remoteplay.register.end", json::object()}}) {
            auto r = c.call(m, p).get();
            if (!r) throw std::runtime_error(std::string(m) + ": " + r.error().message);
        }
        bridge.emit_event("files.roots_changed", json::object());
        (void)c.call("nosuch.method").get();
        (void)c.call("plugins.getInfo", {{"id", "missing"}}).get();
        bridge.emit_event("system.warning", {{"message", "contract"}});
        std::this_thread::sleep_for(50ms);
        c.disconnect();

        // Server answer to an unparseable message: "id": null.
        auto raw = std::make_unique<Recording>(bridge.make_transport());
        if (!raw->connect({}, 1s)) throw std::runtime_error("raw connect");
        std::string text;
        raw->receive(text, 1s);
        raw->send("{garbage");
        raw->receive(text, 1s);
        raw->close();
    } catch (const std::exception& e) {
        std::cerr << "contract_dump failed: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
