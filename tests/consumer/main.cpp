// SPDX-License-Identifier: Apache-2.0
#include <cstdio>

#include "nova/client.hpp"
#include "nova/nova_c.h"
#include "nova/protocol.hpp"

int main() {
    auto proof = nova::protocol::pairing_proof("123456", "p-0001", "000102030405060708090a0b0c0d0e0f");
    nova::Client client;  // not connected; just checks linking
    bool ok = proof == "0d150dcaf907edd6feee9166593ce849db1674277bafcf467723aeb13d0d71cf" &&
              nova_abi_version() == NOVA_C_ABI_VERSION && client.state() == nova::ConnectionState::Disconnected;
    std::puts(ok ? "consumer ok" : "consumer FAILED");
    return ok ? 0 : 1;
}
