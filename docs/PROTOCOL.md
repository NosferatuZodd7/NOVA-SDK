# NOVA Bridge protocol — version 1.0

Status: **draft contract, v1.0**. This file is the single source of truth for the
wire format shared by NOVA-SDK (clients) and the NOVA Runtime (repository
NOVA-HEN, the Bridge server).
OrbisLink and OrbisLinkTV link here instead of copying it.

JSON Schemas (draft 2020-12) live in `protocol/schemas/`: `request`,
`params` (the params of every method in §6), `response`, `error`, `event`,
`handshake` (the `hello` event), `capability-manifest` and `job`. They are
normative for what a 1.0 sender emits where this prose and a schema disagree;
what a receiver must tolerate beyond them (names and members from a newer
minor) is in §9. Other result shapes are in Appendix B. Appendix A has test vectors for every hash a client computes, and
`protocol/testvectors/crypto-v1.json` has the same cases and more in
machine-readable form, so a client that does not use NOVA-SDK can check itself.
How apps see a console through one provider-independent interface
(ConsoleProvider, with NOVA as one provider) is defined in
[PROVIDER.md](PROVIDER.md); it is app-side and adds no method here.

## 1. Transport

- One WebSocket connection (RFC 6455, text frames, UTF-8 JSON) per client
  carries requests, responses and events. Binary/media data never goes through
  the Bridge (Remote Play uses its own transport). A binary frame closes the
  connection with status 1003, a text message that is not valid UTF-8 with
  1007; neither is answered.
- Default endpoint: `ws://<console>:7710/nova/v1`. Port 7710 was chosen to avoid
  the ports already used by known homebrew services (2121, 2323, 3232, 8000,
  8080, 9020, 9021, 9023, 9081, 9090, 12800).
- The server binds to the LAN interface only when LAN access is enabled in the
  NOVA configuration (opt-in); by default it binds to `127.0.0.1`.
- **No TLS in v1.** The console runtime has no TLS stack we can rely on. v1
  therefore provides authentication, integrity and replay protection (§4), but
  **not confidentiality**: anyone on the LAN can read traffic, and a passive
  observer of the *pairing exchange* can learn the device secret. Pair only on a
  trusted network. TLS is deferred to a later protocol version (§4.4).
- Message size: a WebSocket message (one frame, or fragments that add up) of
  more than 256 KiB is refused by the WebSocket layer: the server closes the
  connection with status 1009 as soon as a frame header declares a length over
  the limit (or the fragments exceed it), without answering. A server may send
  a `PAYLOAD_TOO_LARGE` error with `"id":null` just before closing; clients must
  not rely on it. `PAYLOAD_TOO_LARGE` as an ordinary error response (connection
  stays open) is only used where a complete message over 256 KiB reaches the
  request layer without WebSocket framing (e.g. an in-process transport). A
  params value over its schema limit is `INVALID_REQUEST`.
- At most 64 requests in flight per connection (a request above that is
  answered with `RATE_LIMITED`, retryable, with `retry_after_ms`, and is not
  executed); list results are paginated (`limit` ≤ 200, `cursor`).

## 2. Envelopes

Every message has `protocol: "nova.bridge"` and `version: "1.0"` (major.minor).
A peer accepts any `1.x` and rejects other majors with `UNSUPPORTED_VERSION`.

Request (client → server):
```json
{"protocol":"nova.bridge","version":"1.0","id":"c-42","method":"system.getInfo",
 "params":{},"deadline_ms":5000,"seq":7,"mac":"<64 hex>"}
```
- `id`: client-chosen string of 1..64 printable ASCII characters without
  space (0x21–0x7E). Keep it unique per connection: the server does not check,
  and a client that reuses an `id` cannot tell the responses apart.
- `method`: dot-separated lowercase-initial name (schema `request`).
- `params`: an object; absent means `{}`. Members a method does not define
  are ignored.
- `deadline_ms`: optional. It bounds when the response is delivered, not
  whether the request takes effect: the server answers `DEADLINE_EXCEEDED` when
  it cannot answer in time, and the request may already have taken effect or may
  still complete. Clients treat `DEADLINE_EXCEEDED` (and their own timeouts) as
  **unknown outcome**: re-query state before retrying a call that is not
  idempotent; retry a job-starting call with the same `idempotency_key` (§7).
- `deadline_ms`: an integer in 1..3600000.
- `seq`, `mac`: required after login (§4.3). Before login they are not
  needed and are ignored if present. `mac` is the **last** member of the
  request object (§4.3).
- `idempotency_key`: optional on methods that start jobs; 1..128 characters.
- Top-level members not listed here are ignored.
- A sender never repeats a member name in an object. A receiver that does not
  reject a repeated name uses its last occurrence (NOVA-SDK does); the MAC
  still covers the exact text (§4.3).

Success response:
```json
{"protocol":"nova.bridge","version":"1.0","id":"c-42","status":"success","result":{}}
```
Error response:
```json
{"protocol":"nova.bridge","version":"1.0","id":"c-42","status":"error",
 "error":{"code":"CAPABILITY_UNAVAILABLE","message":"…","retryable":false,"details":{}}}
```
Event (server → client):
```json
{"protocol":"nova.bridge","version":"1.0","type":"event","event":"job.progress",
 "event_id":"e-1f…","schema":"1.0","ts":"2026-12-11T10:00:00.000Z","seq":118,
 "source":"nova","correlation_id":"job-9","payload":{}}
```
- An error response whose request `id` could not be determined (unparseable
  JSON, missing or invalid `id`) carries `"id":null`.
- `seq` on events is a monotonic counter per Bridge instance (not per client);
  clients use `event_id` to deduplicate. Delivery is at-most-once per
  connection; after reconnecting, clients resubscribe and re-read state.

## 3. Error codes (stable)

| Code | Meaning | retryable |
|---|---|---|
| `INVALID_REQUEST` | malformed JSON / envelope / params fail schema | no |
| `UNSUPPORTED_VERSION` | protocol major not supported | no |
| `METHOD_NOT_FOUND` | unknown method | no |
| `UNAUTHENTICATED` | not logged in, bad proof, unknown or revoked device | no |
| `PERMISSION_DENIED` | session lacks the method's scope | no |
| `CAPABILITY_UNSUPPORTED` | provider does not implement the capability | no |
| `CAPABILITY_UNAVAILABLE` | implemented but not usable right now | yes |
| `NOT_FOUND` | target object does not exist | no |
| `CONFLICT` | state conflict (e.g. job already finished) | no |
| `RATE_LIMITED` | too many requests; `details.retry_after_ms` | yes |
| `PAYLOAD_TOO_LARGE` | message over 256 KiB without WebSocket framing (§1) | no |
| `DEADLINE_EXCEEDED` | deadline passed; outcome unknown (§2) | yes |
| `BACKEND_ERROR` | provider/platform failure | yes |
| `INTERNAL` | bug in the Bridge | no |
| `REPLAY_DETECTED` | `seq` not increasing or bad `mac` | no |
| `SESSION_EXPIRED` | the session's lifetime is over; log in again (§4.3) | no |

A client that receives a code it does not know follows the response's
`retryable` flag.

### 3.1 Order of checks
A server checks a request in this order and answers the first failure:
1. Transport (§1): an oversized message, a binary frame or invalid UTF-8
   closes the connection. After `SESSION_EXPIRED` was sent, the next message
   closes the connection (§4.3).
2. Limits: more than 64 requests in flight (§1) or over the rate limit
   (§4.3) → `RATE_LIMITED`. The request is not executed.
3. Envelope (§2): `INVALID_REQUEST` (`"id":null` if no valid `id`), or
   `UNSUPPORTED_VERSION`.
4. After login: missing or wrong `seq`/`mac` → `REPLAY_DETECTED`, then close;
   session over → `SESSION_EXPIRED`; device revoked → `UNAUTHENTICATED`, then
   close.
5. Unknown method → `METHOD_NOT_FOUND`.
6. Before login, a method other than those allowed pre-login (§4.3) →
   `UNAUTHENTICATED`.
7. The method's capability is not supported → `CAPABILITY_UNSUPPORTED`.
8. The session lacks the method's scope → `PERMISSION_DENIED` (except
   self-revocation, §4.2).
9. The capability is not available → `CAPABILITY_UNAVAILABLE`.
10. The method runs: invalid `params` → `INVALID_REQUEST`; then the method's
    own errors (`NOT_FOUND`, `CONFLICT`, `BACKEND_ERROR`, `INTERNAL`, ...);
    `DEADLINE_EXCEEDED` when the answer cannot be given in time (§2).

Support comes before scope: a client must not ask the user to pair again with
more scopes for something the provider does not implement.

## 4. Security

### 4.1 Scopes
`READ_SYSTEM`, `READ_LIBRARY`, `READ_TELEMETRY`, `READ_DIAGNOSTICS`,
`MEDIA_STREAM`, `MEDIA_EXPORT`, `MANAGE_PLUGINS`, `MANAGE_PROFILES`,
`MANAGE_JOBS`, `ADMIN_OPERATIONS`.

Default grant by `client_kind`:
- `tv`: `READ_SYSTEM`, `READ_LIBRARY`, `READ_TELEMETRY`, `READ_DIAGNOSTICS`, `MEDIA_STREAM`.
- `desktop`: the above plus `MEDIA_EXPORT`, `MANAGE_PROFILES`, `MANAGE_JOBS`.
- `MANAGE_PLUGINS` and `ADMIN_OPERATIONS` are never granted by default; the user
  must approve them during pairing through the provider. A provider that has
  no way to ask never grants them.
- `requested_scopes` absent or empty requests the default grant. Otherwise the
  request is the known names in it: names a 1.0 server does not know (from a
  newer minor) are ignored, not an error, so a list of only unknown names
  requests no scope. The grant is never more than requested and approved.
- Clients request only the scopes they need (§4.5).

### 4.2 Pairing
1. `auth.pair.begin` `{client_name, client_kind, requested_scopes[], client_nonce}`
   → `{pairing_id, expires_in_ms}`. `client_nonce` is 32 lowercase hex chars.
   The provider presents a 6-digit code and the client name on its **local
   output channel**, outside this protocol. For the NOVA Runtime v1 that is
   the payload's own output (e.g. the terminal of the loader on the PC that
   sent it), not the TV screen. Clients
   tell the user where their provider shows the code and never promise an
   on-screen code. At most one pending pairing; 3 failed completions or 120 s
   expiry cancel it.
2. `auth.pair.complete` `{pairing_id, proof}` where
   `proof = hex(HMAC-SHA256(key=code_ascii, msg="nova-pair|" + pairing_id + "|" + client_nonce))`
   → `{device_id, device_secret (64 hex), granted_scopes[]}`.
   `auth.pair.complete` is only accepted on the connection that sent
   `auth.pair.begin`; on any other connection the `pairing_id` is unknown
   (`NOT_FOUND`). An unknown or expired `pairing_id` → `NOT_FOUND`, which does
   not count toward the failed-authentication limit (§4.3); only a wrong proof
   for a live pairing does.
3. The client stores `device_id` + `device_secret` in secure storage. The secret
   is never sent again. `auth.devices.list` and `auth.devices.revoke` need
   `ADMIN_OPERATIONS`, except that a session may revoke **its own device**
   (`device_id` = the device it logged in as) without it: an app's "unpair"
   works on every provider. A provider may also offer a local way to revoke.
   `auth.devices.revoke` `{device_id}` → `{revoked: device_id}` (the revoked
   device's id as a string). The server sends the `auth.devices.revoke`
   response before it closes the revoked device's connections, including the
   requesting one.

### 4.3 Login and per-message integrity
- On WebSocket open the server sends a `hello` event:
  `payload: {server_nonce (32 hex), bridge_version, protocol_versions:["1.0"], provider}`.
- `auth.login` `{device_id, client_nonce (32 hex), proof}` with
  `proof = hex(HMAC-SHA256(device_secret, "nova-login|" + server_nonce + "|" + client_nonce))`
  → `{session_expires_in_ms, granted_scopes[], capabilities: <manifest>}`.
  (Clarification: `capabilities` here is the array of Capability objects, i.e.
  the same array as `system.getCapabilities().capabilities`.)
  One login per connection: `auth.login` on a connection that is already
  logged in (a signed request like any other) → `CONFLICT`. A new session
  needs a new connection, hence a new `server_nonce`.
- `session_key = HMAC-SHA256(device_secret, "nova-session|" + server_nonce + "|" + client_nonce)`.
- Byte conventions: every HMAC message is the UTF-8 bytes of the string shown.
  `device_secret` is a 64-character lowercase hex string; wherever it is an HMAC
  key, the key is the **32 bytes it decodes to**, never its 64 ASCII
  characters. The pairing-code key is the 6 ASCII digits. `session_key` is the
  raw 32-byte HMAC output and is used as raw key bytes. Every `hex(...)` is
  lowercase. Appendix A gives the expected values, including the wrong value a
  client gets if it uses the ASCII hex as the key.
- Every later request carries `seq` (an integer, start 1, strictly greater
  than the previous request's `seq` on the same connection; gaps are allowed)
  and `mac`. Canonical form: `mac` is the **last member of the top-level
  object**, written compactly, and nothing follows the closing brace, so the
  request text ends with `"mac":"<64 hex>"}`. The order and spacing of the
  other members are free (the MAC covers the exact bytes sent).
  - Sender: serialize the request without `mac`, remove the final `}`, append
    `,"mac":""}`; `mac = hex(HMAC-SHA256(session_key, text))`; send the same
    text with the 64 hex digits inserted between the last two quotes.
  - Receiver: the received text must end with `"mac":"<64 lowercase hex>"}`
    and those digits must equal the parsed top-level `mac`; remove the 64
    digits (the text then ends with `"mac":""}`), compute the HMAC over it and
    compare in constant time.
  - A `"mac"` member nested inside `params` is ordinary data and plays no role
    (Appendix A has a vector). A request whose `mac` is not last fails.
  A bad mac or non-increasing seq → `REPLAY_DETECTED` and the connection closes.
- Session expiry: a session lasts `session_expires_in_ms` from login (1 h).
  The first correctly signed request after that is not executed and gets
  `SESSION_EXPIRED` (not retryable). The session is over: the server closes the
  connection when the next message arrives on it, and may stop delivering events
  once the session has expired. Clients reconnect and log in again (NOVA-SDK
  does this automatically when it has the device credentials).
- Revocation closes all of that device's connections (§4.2).
- Pre-login only `auth.pair.begin`, `auth.pair.complete`, `auth.login` and
  `system.getInfo` (reduced: no firmware/provider details) are allowed.
- Rate limits: 20 requests/s per connection (burst 40); 5 failed
  authentication attempts (`auth.login`, or `auth.pair.complete` with a wrong
  proof for a live pairing) per minute per remote address; further attempts get `RATE_LIMITED`
  with `retry_after_ms`.
- Secrets, proofs, codes and macs are never logged.

### 4.4 Known limitations of v1 (security)
- **L1: no confidentiality, pairing exposed to offline brute force.** v1 has
  no TLS. Anyone who captures the pairing exchange reads `device_secret` from
  the `auth.pair.complete` response, and can recover the 6-digit code from the
  `proof` by trying all 10^6 codes offline in well under a second. With the
  secret an attacker can log in as that device until it is revoked.
- **L2: only requests are authenticated.** Responses and events carry no
  MAC. Someone who can inject traffic on the LAN can forge answers and events
  to a client (but cannot issue requests in its name). Clients treat what
  they receive as untrusted input and never act destructively on an event
  alone.
- What v1 does about it: it assumes a **trusted LAN**; the Bridge binds to
  `127.0.0.1` unless LAN access is enabled in the NOVA configuration (§1);
  online guessing is limited (3 wrong proofs cancel a pairing, which also
  expires after 120 s; 5 failed authentication attempts per minute per address,
  §4.3); pairing needs the code from the provider's local output channel
  (§4.2); scopes are minimal by default (§4.1); devices can be revoked (§4.2).
- TLS (or an authenticated key exchange for pairing) is deferred to a later
  protocol version. It is not part of v1.

### 4.5 Implementation requirements (security)
- **Randomness fails closed.** Every `server_nonce`, `client_nonce`, pairing
  code, `pairing_id` and `device_secret` comes from a cryptographically secure
  random source. If it fails, the peer produces none of them and never falls
  back to a weaker source: a server answers `auth.pair.begin`,
  `auth.pair.complete` and `auth.login` with `CAPABILITY_UNAVAILABLE`; a
  client sends no pairing or login request (NOVA-SDK fails the call locally).
- **Local by default.** The Bridge listens on `127.0.0.1` until LAN access is
  enabled (§1).
- **Minimal scopes.** Defaults are per `client_kind` (§4.1); privileged scopes
  need approval; clients request only what they need.
- **Secrets.** `device_secret` lives in secure storage on the client and is
  sent once (§4.2). Proofs and macs are compared in constant time (§4.3).
  Secrets, proofs, codes and macs are never logged (§4.3).

## 5. Capabilities

`system.getCapabilities` → `{capabilities: [Capability]}`:
```json
{"id":"telemetry.metrics","supported":true,"available":true,
 "permission_required":"READ_TELEMETRY","granted":true,"provider":"nova",
 "platforms":["ps4"],"limitations":[],"version":"1.0"}
```
`supported` = the provider implements it; `available` = usable now;
`granted` = the current session has the scope. A method whose capability is not
supported returns `CAPABILITY_UNSUPPORTED`; never a fake success.

## 6. Methods (v1.0)

| Method | Scope | Capability id | Notes |
|---|---|---|---|
| `auth.pair.begin` / `auth.pair.complete` / `auth.login` | — | — | §4 |
| `auth.devices.list` | `ADMIN_OPERATIONS` | `auth.devices` | |
| `auth.devices.revoke` `{device_id}` | `ADMIN_OPERATIONS` (own device: none) | `auth.devices` | `{revoked: device_id}` (§4.2) |
| `system.getInfo` | `READ_SYSTEM` | `system.info` | `{bridge_version, protocol_version, platform: ps4\|ps5\|host, firmware?, provider:{id,name,version}}` |
| `system.getStatus` | `READ_SYSTEM` | `system.status` | `{uptime_ms, connections, lan_enabled}` |
| `system.getCapabilities` | `READ_SYSTEM` | `system.capabilities` | §5 |
| `system.getHealth` | `READ_SYSTEM` | `system.health` | `{status: ok\|degraded\|failing, checks:[{id,status,message}]}` |
| `games.getActive` | `READ_LIBRARY` | `games.active` | `{title_id, name, started_at}` or `null` |
| `games.getLibrary` `{cursor?, limit?}` | `READ_LIBRARY` | `games.library` | paginated |
| `sessions.list` / `sessions.getActive` | `READ_SYSTEM` | `sessions` | Bridge client sessions (metadata only) |
| `plugins.list` / `plugins.getInfo {id}` / `plugins.getHealth {id}` | `READ_SYSTEM` | `plugins.read` | |
| `plugins.setEnabled {id, enabled}` | `MANAGE_PLUGINS` | `plugins.manage` | takes effect on next load; returns job |
| `telemetry.getMetrics` | `READ_TELEMETRY` | `telemetry.metrics` | each metric `{id, value, unit, ts, quality: measured\|estimated\|unavailable, source}` |
| `profiles.list` / `profiles.get {id}` | `READ_SYSTEM` | `profiles` | NOVA-owned config profiles |
| `profiles.apply {id}` / `profiles.reset` | `MANAGE_PROFILES` | `profiles` | snapshot before apply, restore on failure |
| `diagnostics.getHealth` / `diagnostics.getLogs {cursor?, limit?, level?}` | `READ_DIAGNOSTICS` | `diagnostics` | redacted |
| `diagnostics.getReport` | `READ_DIAGNOSTICS` | `diagnostics` | returns job |
| `notifications.list` / `notifications.acknowledge {id}` | `READ_SYSTEM` | `notifications` | |
| `events.subscribe {events:[pattern]}` / `events.unsubscribe {events?:[pattern]}` | `READ_SYSTEM` | `events` | §8 |
| `jobs.get {job_id}` / `jobs.list` | `READ_SYSTEM` | `jobs` | |
| `jobs.cancel {job_id}` | `MANAGE_JOBS` | `jobs` | |

There is no shell, memory, process-control or arbitrary-path method, and there
will not be one in the public API.

## 7. Jobs

`{job_id, kind, state: queued|running|completed|failed|cancelled, progress: 0..1,
phase, created_at, updated_at, result?, error?}`. Events `job.started`,
`job.progress`, `job.completed`, `job.failed`, `job.cancelled` carry the job
object as payload with `correlation_id = job_id`. A repeated
`idempotency_key` for the same method within 10 min returns the same job.

## 8. Events (v1.0)

`hello`, `device.connected`, `device.disconnected`, `game.launching`,
`game.started`, `game.exited`, `plugin.loaded`, `plugin.failed`,
`session.started`, `session.ended`, `storage.changed`,
`system.warning`, `system.health_changed`, `job.*`, `update.completed`.
A provider only emits the events it can observe; the capability manifest lists
event support as capability `events.<name>`.

Payloads (members marked `?` may be absent; receivers ignore members not
listed):
- `hello`: §4.3.
- `device.connected` `{device_id, client_name, client_kind}`: a device logged
  in. `device.disconnected` `{device_id}`: one of its connections closed.
- `game.launching` `{title_id}`, `game.started` `{title_id, name?}`,
  `game.exited` `{title_id?}`: the foreground title changes, as
  `games.getActive` reports it.
- `plugin.loaded` `{id, version}`; `plugin.failed` `{id, error,
  consecutive_failures, quarantined}`.
- `storage.changed` `{}`: NOVA's storage changed; re-read what you show.
- `system.warning` `{message, title?}`.
- `system.health_changed` `{status}`: `ok | degraded | failing`, as in
  `system.getHealth`.
- `job.*`: the job object (§7).
- `update.completed` `{version}`: a NOVA update was installed (when it takes
  effect is up to the provider).
- `session.started` `{session_id, device_id}`: a device logged in on some
  connection (a Bridge session, as listed by `sessions.list`, began).
- `session.ended` `{session_id, device_id}`: that session ended because its
  connection closed, it expired (§4.3) or the device was revoked.
- Client-side states such as "reconnecting" are not events: the Bridge cannot
  observe them. (`session.reconnecting` was listed in drafts and is not part of
  v1.)

Subscriptions belong to the connection and end with it; there are no
subscription ids in v1. A pattern is an exact event name, `prefix.*` (matches
`prefix.x` and deeper) or `*` (schema `params`, `event_pattern`).
- `events.subscribe {events: [pattern] (1..32)}` adds the patterns to the
  connection's set → `{subscribed: [every pattern now in the set]}`.
- `events.unsubscribe {events?: [pattern] (1..32)}` removes exactly those
  patterns (patterns not in the set are ignored); without `events` it removes
  all → `{subscribed: [remaining patterns]}`.
- A connection holds at most 64 patterns. A subscribe that would exceed that
  → `INVALID_REQUEST`, and the set stays as it was.
- Only events published after the subscribe response are delivered; after a
  reconnect, subscribe again.

## 9. Versioning

Protocol: major.minor; minors are additive (new methods, optional fields,
events, capabilities, scopes, error codes). Removed methods go through one
minor with `deprecated: true` in the manifest first. SDK and Bridge follow
SemVer independently; the contract test suite runs the SDK against the Bridge.

What every 1.x receiver tolerates, so that minors stay additive:
- unknown members in any object (envelopes, params, results, payloads);
- unknown scope names: a server ignores them in `requested_scopes` (§4.1); a
  client ignores them in `granted_scopes` and skips a capability whose
  `permission_required` it does not know (it cannot use it);
- unknown capability ids and event names: ignored; a pattern such as `*` may
  deliver events the client does not know;
- unknown error codes: handled by `retryable` (§3).

## Appendix A. Test vectors

All values are lowercase hex; strings are UTF-8. This appendix is checked by
`tests/test_crypto.cpp`.

Machine-readable vectors: `protocol/testvectors/crypto-v1.json` has these cases
plus a second key set, free member order and spacing, UTF-8 params (raw and
`\u`-escaped), and requests a receiver must reject (`valid: false`: `mac` not
last, trailing newline, uppercase hex, tampered text, `mac` only inside
params). It is normative like this appendix; its `conventions` member says how
each field is computed. `protocol/testvectors/verify.py` recomputes every case
with Python's standard library and checks that this appendix matches the file
(ctest `protocol.testvectors`); nova-conformance checks its own crypto against
the file at the start of every run (`selftest.crypto_vectors`).

| Input | Value |
|---|---|
| pairing code | `123456` |
| `pairing_id` | `p-0001` |
| `client_nonce` | `000102030405060708090a0b0c0d0e0f` |
| `server_nonce` | `0f0e0d0c0b0a09080706050403020100` |
| `device_secret` | `00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff` |
| pairing `proof` | `0d150dcaf907edd6feee9166593ce849db1674277bafcf467723aeb13d0d71cf` |
| login `proof` | `f8d7a9a99390edf55f8f28be11a747cb6ae9a42ee47bcb6aab42294daa519a9e` |
| `session_key` | `efe40f15a47b610223f7fead6ee4fcc36ca8b05411c76a7db6884483fe345b6a` |

HMAC key check: the login `proof` above is
`HMAC-SHA256(key = the 32 bytes of device_secret, msg = "nova-login|0f0e0d0c0b0a09080706050403020100|000102030405060708090a0b0c0d0e0f")`.
A client that wrongly uses the 64 ASCII characters of `device_secret` as the
key gets `a7787786f2156f1c19390bc4042ca20b132c1432d50700816025d7571a1b6210`
instead.

Signed request with that session key (`seq` 1). Text that is MACed (`mac`
last, empty):
```
{"id":"c-1","method":"system.getInfo","params":{},"protocol":"nova.bridge","seq":1,"version":"1.0","mac":""}
```
Wire text:
```
{"id":"c-1","method":"system.getInfo","params":{},"protocol":"nova.bridge","seq":1,"version":"1.0","mac":"aa70ea742b2edd983baf27de1dbd067df4ba9e1d3fb99fbe4176d3a96d798580"}
```
A nested `"mac"` in params is ordinary data (`seq` 2); this wire text verifies:
```
{"id":"c-2","method":"system.getStatus","params":{"note":{"mac":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"protocol":"nova.bridge","seq":2,"version":"1.0","mac":"571243fabc9e7f7ec6511d2aefde99607cdc947e77203fd1f6643dd699690691"}
```

## Appendix B. Result shapes (informative)

§6 fixes method names, scopes and capabilities; the shapes below are the ones
NOVA-SDK 0.1 parses and the mock Bridge returns. Clients ignore unknown fields.
Paginated results are `{items: [...], next_cursor: string|null}`; `cursor` is
opaque to clients.

| Method | Result |
|---|---|
| `auth.pair.begin` | `{pairing_id, expires_in_ms}` |
| `auth.pair.complete` | `{device_id, device_secret, granted_scopes[]}` |
| `auth.devices.list` | `{devices: [{device_id, client_name, client_kind, granted_scopes[], paired_at}]}` |
| `auth.devices.revoke` | `{revoked: device_id}` |
| `system.getCapabilities` | `{capabilities: [Capability]}` |
| `games.getActive` | `{title_id, name, started_at}` or `null` |
| `games.getLibrary` | page of `{title_id, name}` |
| `sessions.list` | `{sessions: [Session]}`; Session = `{session_id, device_id, client_name, client_kind, started_at, active}` |
| `sessions.getActive` | the caller's own Session |
| `plugins.list` | `{plugins: [{id, name, version, enabled, loaded}]}` |
| `plugins.getInfo` | one plugin object; `plugins.getHealth` → health object as `system.getHealth` |
| `plugins.setEnabled`, `diagnostics.getReport` | Job (§7) |
| `telemetry.getMetrics` | `{metrics: [Metric]}` |
| `profiles.list` | `{profiles: [{id, name, description, active}], active_profile}` |
| `profiles.get` | one profile; `profiles.apply` / `profiles.reset` → `{active_profile: id\|null}` |
| `diagnostics.getHealth` | health object; `diagnostics.getLogs` → page of `{ts, level, message, source}` (`level` filter is a minimum: debug < info < warn < error) |
| `notifications.list` | `{notifications: [{id, ts, level, title, message, acknowledged}]}`; `acknowledge` → `{id, acknowledged: true}` |
| `events.subscribe` / `events.unsubscribe` | `{subscribed: [pattern]}`: the connection's patterns after the call (§8) |
| `jobs.get` / `jobs.cancel` | Job; `jobs.list` → `{jobs: [Job]}` |
