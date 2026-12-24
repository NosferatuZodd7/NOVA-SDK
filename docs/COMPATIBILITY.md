# Compatibility and versioning

## Protocol

The wire protocol is versioned `major.minor` (PROTOCOL.md §9) independently
of the SDK. This SDK speaks protocol **1.x**: it sends `"version":"1.0"` and
accepts any `1.x` from the Bridge. Minor versions are additive; the SDK
ignores unknown fields, decodes unknown error codes as `ErrorCode::Unknown`
and keeps unknown capabilities in the manifest.

A method may be newer than the Bridge. Look for its capability first
(`client.capability("storage.space")`: absent, or not `supported`, means that
this Bridge does not offer it); an older Bridge answers `METHOD_NOT_FOUND`,
which is not a failure.

## SDK (SemVer)

The SDK follows Semantic Versioning. While the version is `0.y.z`, minor
releases may break the C++ API; this is called out in the changelog.

| Surface | Stability |
|---|---|
| C ABI (`nova/nova_c.h`) | Stable within `NOVA_C_ABI_VERSION`. Functions are only added; enum values and struct layouts are only appended (structs carry `struct_size`). The shared library SONAME follows the ABI version (`libnova_c.so.1`). |
| C++ API (`nova::Client`, `nova::protocol`) | Source compatible within a minor release once 1.0 is reached; no binary (ABI) guarantee for C++, rebuild against the headers you ship. |
| `ErrorCode` / `nova_status_t` numbers | Never renumbered. |
| JSON Schemas (`protocol/schemas`) | Follow the protocol version; the `$id` contains the protocol major (`/v1/`). |
| Mock Bridge fixtures | Development aid, may change in any release. |

## Platforms

| Platform | Status |
|---|---|
| Linux (GCC 13, Clang 18) | Built and tested in CI |
| macOS | Expected to work (POSIX sockets); not tested in CI |
| Windows (MSVC, MinGW-w64) | Built and tested in CI (TCP transport over Winsock, random source `BCryptGenRandom`) |
| Console targets | `nova::protocol` is plain C++17 with no OS calls except the replaceable random source. Built for PS4 and PS5 in the NOVA Runtime's CI; seen to work in part on one PS4 (the Runtime's `v0.1.0-dev.2`), never run on a PS5 |

Windows notes for hosts:
- Windows retries a refused TCP connection for about two seconds, so a closed
  port often shows up as `connect timed out`, not as a refusal. Treat a connect
  timeout there as "port closed or the console did not answer".
- Not confirmed: whether `shutdown()` on a socket wakes a `select()` that
  another thread is waiting in. The SDK does not rely on it: its waits last at
  most 100 ms at a time and check for a close in between, so `close()` ends a
  pending `ITransport::connect()` or `receive()` within about 100 ms (tested in CI).

## Dependencies

nlohmann/json 3.11.3 (vendored, part of the public `nova::protocol` headers).
If your project also uses nlohmann/json, use the same version to avoid ODR
issues.
