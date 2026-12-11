// SPDX-License-Identifier: Apache-2.0
// Connects to a Bridge (or nova-mock-bridge), pairs if no credentials are
// given, logs in and prints the negotiated capability manifest.
//
//   cpp_list_capabilities <host> [port] [device_id device_secret]
//
// Without credentials the program starts pairing, asks for the 6-digit code
// (the provider shows it on its local output channel, PROTOCOL.md 4.2) and
// prints the new credentials. Store them securely.
#include <cstdlib>
#include <iostream>
#include <string>

#include "nova/client.hpp"

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: " << argv[0] << " <host> [port] [device_id device_secret]\n";
        return 2;
    }
    nova::ConnectionOptions opts;
    opts.endpoint.host = argv[1];
    if (argc > 2) opts.endpoint.port = static_cast<std::uint16_t>(std::atoi(argv[2]));
    if (argc > 4) opts.credentials = nova::DeviceCredentials{argv[3], argv[4]};
    opts.client_name = "nova-sdk example";

    nova::Client client;
    if (auto r = client.connect(opts); !r) {
        std::cerr << "connect failed: " << nova::protocol::to_string(r.code()) << ": " << r.error().message << "\n";
        return 1;
    }

    if (!opts.credentials) {
        auto ticket = client.pair_begin(opts.client_name, nova::ClientKind::Desktop).get();
        if (!ticket) {
            std::cerr << "pairing failed: " << ticket.error().message << "\n";
            return 1;
        }
        std::cout << "Enter the 6-digit pairing code: " << std::flush;
        std::string code;
        std::getline(std::cin, code);
        auto paired = client.pair_complete(*ticket, code).get();
        if (!paired) {
            std::cerr << "pairing failed: " << nova::protocol::to_string(paired.code()) << "\n";
            return 1;
        }
        // Printed for the example only; a real app keeps the secret in secure storage.
        std::cout << "device_id=" << paired->credentials.device_id
                  << " device_secret=" << paired->credentials.device_secret << "\n";
        if (auto login = client.login(paired->credentials).get(); !login) {
            std::cerr << "login failed: " << login.error().message << "\n";
            return 1;
        }
    }

    std::cout << "granted scopes:";
    for (const auto& s : client.granted_scopes().to_strings()) std::cout << " " << s;
    std::cout << "\n\n";
    for (const auto& cap : client.capabilities()) {
        std::cout << (cap.usable() ? "[usable]      " : cap.supported ? "[not usable]  " : "[unsupported] ") << cap.id;
        if (cap.permission_required) std::cout << "  (" << nova::protocol::to_string(*cap.permission_required) << ")";
        for (const auto& l : cap.limitations) std::cout << "\n                note: " << l;
        std::cout << "\n";
    }
    client.disconnect();
    return 0;
}
