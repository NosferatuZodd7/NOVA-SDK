# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - Unreleased

### Added
- `nova::protocol`: envelopes with strict decoding and size/depth limits,
  stable error codes, scopes and default grants, capability and job types,
  method table, pairing/login proofs, session key derivation, per-message MAC
  (`compute_mac` / `verify_mac`), SHA-256, HMAC-SHA256, SHA-1, hex, base64,
  pluggable random source, RFC 6455 frame codec and upgrade handshake.
- `nova::client`: C++17 client with typed domain APIs, futures, deadlines,
  event subscriptions, pairing, capability negotiation at login, automatic
  reconnect with bounded exponential backoff and jitter; WebSocket (POSIX)
  and in-process transports.
- `nova_c`: stable C ABI (shared and static).
- Mock Bridge library and `nova-mock-bridge` executable with JSON fixtures.
- JSON Schemas (draft 2020-12) and a contract test validating recorded traffic.
- `nova-conformance`: CLI that checks a Bridge against PROTOCOL.md (text or
  JSON report, non-zero exit on failure), run by ctest against the mock Bridge.
- Unit, integration (in-process and loopback TCP) and C ABI tests; CI workflow.

### Protocol document
- Clarified HMAC key bytes, the MAC placeholder rules, `"id":null` error
  responses and the login `capabilities` field; added test vectors
  (Appendix A) and informative result shapes (Appendix B).
