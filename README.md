<img src="docs/assets/logo.png" width="160">

# NOVA-SDK

Client SDK for the **NOVA Bridge protocol** ([docs/PROTOCOL.md](docs/PROTOCOL.md)):
the WebSocket/JSON API that the NOVA Runtime (repository NOVA-HEN, the Bridge
server) exposes on a console and that apps such as OrbisLink and OrbisLinkTV use.

What is in this repository:

| Component | Target | What it is |
|---|---|---|
| `protocol/` | `nova::protocol` | Socket-free protocol library: envelopes, strict JSON validation, error codes, scopes, capabilities, jobs, pairing/login proofs, per-message MAC, SHA-256/HMAC/SHA-1/base64, RFC 6455 frame + handshake codec. Shared with the Bridge server. |
| `client/` | `nova::client` | C++17 client: connect, pairing, login, typed domain APIs, futures, deadlines, events, reconnect with backoff. TCP WebSocket and in-process transports. |
| `client/` (`nova/provider.hpp`, `nova/nova_provider.hpp`) | `nova::client` | `ConsoleProvider`: one app-side interface for whatever runs on the console (ten capabilities, each supported, unsupported or untested; six typed errors), and `NovaProvider`, its NOVA implementation. Contract: [docs/PROVIDER.md](docs/PROVIDER.md). |
| `capi/` | `nova::c`, `nova::c_static` | Stable C ABI (`nova/nova_c.h`) for other languages. |
| `mock_bridge/` | `nova::mock_bridge`, `nova-mock-bridge` | Mock Bridge implementing the server side of the protocol from JSON fixtures (`fixtures/`). For tests and for app development without a console. |
| `protocol/schemas/` | | JSON Schemas (draft 2020-12) of the wire messages. |
| `protocol/testvectors/` | | Crypto test vectors (pairing/login proofs, session key, request MAC) for clients written without the SDK, with a Python verifier. |
| `conformance/` | `nova-conformance` | CLI that checks any Bridge against PROTOCOL.md, one PASS/FAIL/SKIP line per check. |

Status: **0.1.1, unreleased**. Protocol v1 is a freeze candidate, not yet
declared frozen ([CHANGELOG.md](CHANGELOG.md)). The SDK is tested against its
mock Bridge, and the conformance tool also against the NOVA Runtime's host
build. Nothing has been validated on console hardware.

## Build

Requirements: CMake ≥ 3.16, a C++17 compiler (tested with GCC 13 and Clang 18),
POSIX sockets (Linux, macOS). Python 3 with `jsonschema` is optional (schema
contract test). No other dependencies: nlohmann/json is vendored.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DNOVA_WARNINGS_AS_ERRORS=ON
cmake --build build -j2
ctest --test-dir build --output-on-failure
```

Options: `NOVA_BUILD_CLIENT`, `NOVA_BUILD_C_API`, `NOVA_BUILD_MOCK_BRIDGE`,
`NOVA_BUILD_CONFORMANCE`, `NOVA_BUILD_TESTS`, `NOVA_BUILD_EXAMPLES`,
`NOVA_INSTALL` (the last five default to ON only when this is the top-level
project), `NOVA_WARNINGS_AS_ERRORS`.

### Using it from another CMake project

```cmake
# Either vendored: tests, examples and the mock are not built in this mode
add_subdirectory(third_party/nova-sdk)
# or installed (cmake --install build --prefix <prefix>)
find_package(nova-sdk 0.1 REQUIRED)

target_link_libraries(my_server PRIVATE nova::protocol)  # Bridge side
target_link_libraries(my_app PRIVATE nova::client)       # C++ client
target_link_libraries(my_tool PRIVATE nova::c)           # C ABI
```

## Quick start

Run the mock Bridge (prints the pairing code, as a provider does on its local output channel):

```sh
./build/mock_bridge/nova-mock-bridge --pairing-code 123456
# or skip pairing: --provision-device desktop prints device credentials as JSON
```

C++:

```cpp
#include "nova/client.hpp"

nova::Client client;
nova::ConnectionOptions opts;
opts.endpoint.host = "127.0.0.1";                       // console address
opts.credentials = nova::DeviceCredentials{id, secret};  // from pairing
if (auto r = client.connect(opts); !r) { /* r.error().code, r.error().message */ }

auto info = client.system().get_info().get();            // nova::Result<SystemInfo>
if (info) std::cout << info->platform << "\n";

client.subscribe({"job.*"}, [](const nova::EventMessage& e) { /* on I/O thread */ });
```

C:

```c
nova_client_t* c; nova_connect_options_t o; char* json = NULL;
nova_client_create(&c);
nova_connect_options_init(&o);
o.host = "127.0.0.1";
nova_client_connect(c, &o, NULL);
nova_client_get_system_info(c, &json);
nova_string_free(json);
nova_client_destroy(c);
```

Full examples: [examples/cpp_list_capabilities.cpp](examples/cpp_list_capabilities.cpp),
[examples/c_system_info.c](examples/c_system_info.c). API guide: [docs/API.md](docs/API.md).
Apps that want one interface for whatever runs on the console use
`ConsoleProvider` and its NOVA implementation `NovaProvider`
([docs/PROVIDER.md](docs/PROVIDER.md)); it is app-side and adds nothing to the
wire protocol.

## Conformance tool

`nova-conformance` connects to a running Bridge and checks it against
[docs/PROTOCOL.md](docs/PROTOCOL.md): hello and version negotiation, error
codes for malformed/oversized/unknown/unauthenticated requests, pairing and
login proofs, MAC and `seq` enforcement (replay → `REPLAY_DETECTED`), scope
denial, the capability manifest, events and jobs. `--limits` adds the
connection-limit, frame size, pipelining, rate-limit and failed-authentication
checks (the last ones block pairing and logins from your address for a minute,
so they run last). The session-expiry check runs when the Bridge's session
lifetime is at most 15 s (`nova-mock-bridge --session-ttl-ms`).

```sh
# After auth.pair.begin the provider prints a pairing code locally; give it one of three ways:
nova-conformance ws://192.0.2.10:7710/nova/v1 --code-stdin      # type it when asked
nova-conformance ws://192.0.2.10:7710/nova/v1 --code-file code.txt
nova-conformance ws://127.0.0.1:7710/nova/v1 --code 123456 --limits --json
```

Output is one `PASS|FAIL|SKIP <check>[: reason]` line per check (or a JSON
report with `--json`); the exit code is 1 if any check fails, 2 on a usage
error. The tool pairs a new device named `nova-conformance` on the Bridge.
With `--revoke-self` it revokes that device at the end (a device may revoke
itself without `ADMIN_OPERATIONS`); otherwise revoke it from an app or the
console. `conformance/run_with_bridge.py` starts a local Bridge executable,
passes it the code it prints and runs the tool; ctest uses it against the mock
Bridge (`nova-mock-bridge --approve-privileged --with-unavailable-sample`, so
the capability-rejection checks run instead of being skipped).

## Security notes and limitations

- **No TLS in protocol v1.** Requests are authenticated (HMAC session key),
  integrity-protected and replay-protected (`seq` + `mac`), but **not
  encrypted**. Anyone on the LAN can read the traffic, and a passive observer
  of the pairing exchange can learn the device secret. Pair only on a trusted
  network. TLS or an authenticated key exchange for pairing is planned for a
  later protocol version.
- Responses and events from the Bridge are not MACed in v1, so never delete
  stored credentials because of an error alone (PROTOCOL.md §4.4 L2).
- On the NOVA Runtime v1 the pairing code is printed on the payload loader's
  connection, which crosses the LAN in cleartext: close it when you are not
  pairing (PROTOCOL.md §4.4 L3).
- The device secret is returned by `pair_complete`; store it in the platform's
  secure storage (PROTOCOL.md §4.5). The SDK never logs secrets, proofs or MACs.
- The TCP transport is POSIX only; Windows (winsock) is a TODO. The in-process
  transport works everywhere.
- The mock Bridge is a development tool; it prints pairing codes to stdout on
  purpose (stdout is its local output channel) and keeps devices in memory only.

## License

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). The maintainer chose
Apache-2.0 (it was MIT up to 0.1.0) for its explicit patent grant. Apache-2.0
code can be used by GPL-3.0 and AGPL-3.0 programs (not by GPL-2.0-only ones).
Third-party code keeps its own license: nlohmann/json is MIT, see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
Versioning policy: [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md). Changes:
[CHANGELOG.md](CHANGELOG.md).
