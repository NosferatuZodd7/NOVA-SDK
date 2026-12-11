# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.1] - Unreleased

### Added
- `nova-conformance`: CLI that checks a Bridge against PROTOCOL.md (text or
  JSON report, non-zero exit on failure), run by ctest against the mock Bridge.
  `--revoke-self` revokes the test device at the end when the console granted
  `ADMIN_OPERATIONS`, and skips with a reason otherwise.
- Mock Bridge: `--with-unavailable-sample` / `unavailable_sample` (off by
  default) reports one unsupported and one unavailable capability.
- Mock Bridge: the 64 in-flight request limit, and `auth.pair.complete`
  bound to the connection that ran `auth.pair.begin`.

### Protocol document
- Stated that a request above the 64 in-flight limit gets `RATE_LIMITED`
  (with `retry_after_ms`) and is not executed; that the failed-authentication
  limit counts wrong `auth.pair.complete` proofs as well as failed logins; and
  that `seq` may have gaps but must be strictly greater than the previous
  request's. The mock Bridge implements all three; `nova-conformance` checks
  the shared failed-authentication limit (`limits.failed_pairing_counts`).
- Made normative: `auth.devices.revoke` returns `{revoked: device_id}` and
  answers before it closes the revoked device's connections;
  `auth.pair.complete` is only accepted on the connection that ran
  `auth.pair.begin`, and an unknown, expired or other connection's
  `pairing_id` gets `NOT_FOUND` without counting as a failed authentication.
  The mock Bridge follows this; `nova-conformance` checks it
  (`auth.revoke_self`, `pairing.other_connection`, `pairing.unknown_id`,
  `limits.unknown_pairing_not_counted`).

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
- Unit, integration (in-process and loopback TCP) and C ABI tests; CI workflow.

### Protocol document
- Clarified HMAC key bytes, the MAC placeholder rules, `"id":null` error
  responses and the login `capabilities` field; added test vectors
  (Appendix A) and informative result shapes (Appendix B).
