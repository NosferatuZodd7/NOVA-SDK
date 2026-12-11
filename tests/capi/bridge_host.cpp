// SPDX-License-Identifier: Apache-2.0
// C-callable helper that runs a mock Bridge on loopback for the C ABI test.
#include <cstring>
#include <memory>

#include "nova/mock_bridge.hpp"
#include "nova/protocol/scopes.hpp"

namespace {
std::unique_ptr<nova::mock::MockBridge> g_bridge;
}

extern "C" int test_bridge_start(unsigned short* port) {
    nova::mock::MockBridgeConfig cfg;
    cfg.fixtures_dir = NOVA_FIXTURES_DIR;
    cfg.pairing_code = "135790";
    g_bridge = std::make_unique<nova::mock::MockBridge>(cfg);
    auto p = g_bridge->listen("127.0.0.1", 0);
    if (!p) return -1;
    *port = *p;
    return 0;
}

extern "C" void test_bridge_emit(const char* name) { g_bridge->emit_event(name, {{"from", "c-test"}}); }

extern "C" void test_bridge_stop(void) { g_bridge.reset(); }
