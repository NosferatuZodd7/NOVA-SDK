# NOVA Bridge protocol — version 1.0

Status: **draft contract, v1.0** (not frozen). Section 10 adds **draft 1.2**
items (read-only files metadata, a kernel-log relay, console notices, approval
by an on-screen code, a discovery probe, free disk space and Remote Play
registration): an additive minor that
is **not released and needs a hardware test**; nothing in it is frozen either.
This file is the single source of truth for the
wire format shared by NOVA-SDK (clients) and the NOVA Runtime (repository
NOVA-HEN, the Bridge server).
OrbisLink and OrbisLinkTV link here instead of copying it.

JSON Schemas (draft 2020-12) live in `protocol/schemas/`: `request`,
`params` (the params of every method in §6), `response`, `error`, `event`,
`handshake` (the `hello` event), `capability-manifest` and `job`. They are
normative for what a 1.0 sender emits where this prose and a schema disagree;
what a receiver must tolerate beyond them (names and members from a newer
minor) is in §9. Result shapes are in Appendix B, which is normative too. Appendix A has test vectors for every hash a client computes, and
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
- Connections: a server accepts at least 8 and at most 64 concurrent
  connections (its limit is fixed in that range). Beyond its limit it refuses the upgrade with HTTP 503 and a `Retry-After` header
  (seconds). A client waits at least that long before it tries again, and
  treats a 503 as "a Bridge is there but full", not as "no Bridge".
- Pre-login idle timeout: a connection that has not logged in within 30 s of
  opening is closed (1008, `idle`). While a pairing begun on that connection is
  pending it stays open; the 30 s start again when that pairing ends (§4.2).
- `Origin`: v1 has no browser clients. A server refuses with HTTP 403 any
  upgrade request that carries an `Origin` header, and clients must not send
  one. Browsers always send it on WebSocket upgrades, so a web page cannot
  reach the Bridge, not even one on the same host.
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
- The 256 KiB limit and a JSON nesting depth of 32 apply in both directions.
  A request nested deeper → `INVALID_REQUEST`. A server keeps every message it
  sends under both (a page then holds fewer items); a client may close with
  1009, or drop, a server message over them.
- At most 64 requests in flight per connection (a request above that is
  answered with `RATE_LIMITED`, retryable, with `retry_after_ms`, and is not
  executed). The lists Appendix B marks as pages are paginated (`limit` ≤ 200,
  `cursor`). The other lists (jobs, sessions, plugins, profiles,
  notifications) are returned whole, so a server bounds what it keeps for them
  such that a full result fits in 256 KiB; Appendix B says which bound applies.
- Close codes: 1003, 1007 and 1009 as above. A server that closes for a
  protocol reason uses 1008 with one of these reasons: `replay` (§4.3),
  `revoked` (§4.2), `expired` (§4.3), `idle` (above); on shutdown it uses 1001.
  For a session (a connection that has logged in), the error sent just before
  the close says why; clients rely on that error, not on the close code or
  reason. The `idle` close of a connection that never logged in has no
  preceding error.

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
- `seq`, `mac`: required after login (§4.3). Before login they are optional;
  if present they must still be well-formed (`seq` an integer of at least 1,
  `mac` a string), and their values are not checked. A malformed one is
  `INVALID_REQUEST` at any time (§3.1 step 3). `mac` is the **last** member of
  the request object (§4.3).
- `idempotency_key`: optional on methods that start jobs; 1..128 characters.
- Lengths: every string length limit in this document and in the schemas
  counts Unicode code points (as JSON Schema `maxLength` does), not UTF-8
  bytes or UTF-16 code units.
- Integers are JSON numbers written without a fraction or an exponent
  (`5000`, not `5000.0` or `5e3`).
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
 "error":{"code":"CAPABILITY_UNAVAILABLE","message":"…","retryable":true,"details":{}}}
```
Event (server → client):
```json
{"protocol":"nova.bridge","version":"1.0","type":"event","event":"job.progress",
 "event_id":"e-1f…","schema":"1.0","ts":"2026-12-11T10:00:00.000Z","seq":118,
 "source":"nova","correlation_id":"job-9",
 "payload":{"job_id":"job-9","kind":"diagnostics.report","state":"running","progress":0.5,
            "phase":"collect","created_at":"2026-12-11T09:59:58.000Z","updated_at":"2026-12-11T10:00:00.000Z"}}
```
- A server message is an event if and only if its `type` is `"event"`;
  otherwise it is a response and has `status`. Responses never carry a `type`
  member in 1.x.
- An error response whose request `id` could not be determined (unparseable
  JSON, missing or invalid `id`) carries `"id":null`. The server also sends
  two unsolicited errors with `"id":null`, each just before it closes the
  connection: `SESSION_EXPIRED` at session expiry (§4.3) and `UNAUTHENTICATED`
  when the device is revoked (§4.2).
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
| `CONFLICT` | state conflict (e.g. job already finished, another pairing pending §4.2) | no |
| `RATE_LIMITED` | too many requests; `details.retry_after_ms` | yes |
| `PAYLOAD_TOO_LARGE` | message over 256 KiB without WebSocket framing (§1) | no |
| `DEADLINE_EXCEEDED` | deadline passed; outcome unknown (§2) | yes |
| `BACKEND_ERROR` | provider/platform failure | yes |
| `INTERNAL` | bug in the Bridge | no |
| `REPLAY_DETECTED` | `seq` not increasing or bad `mac` | no |
| `SESSION_EXPIRED` | the session's lifetime is over; log in again on a new connection (§4.3) | no |

For the codes in this table, `retryable` always equals the table value.
`retryable` means a later call may succeed; it does not mean the first call had
no effect (`DEADLINE_EXCEEDED`: see §2). A client that receives a code it does
not know follows the response's `retryable` flag. A client never retries a
non-retryable error on its own. `details.retry_after_ms` may accompany a
non-retryable error (`CONFLICT` for a pending pairing, §4.2): there it tells the
client when a new attempt started by the user can succeed.

### 3.1 Order of checks
A server checks a request in this order and answers the first failure:
1. Transport (§1): an oversized message, a binary frame or invalid UTF-8
   closes the connection.
2. Limits: more than 64 requests in flight (§1), or over 20 requests/s on
   this connection (§4.3) → `RATE_LIMITED`. The request is not executed. A
   `RATE_LIMITED` answer carries the request `id` when one can be read,
   otherwise `null`.
3. Envelope (§2): `INVALID_REQUEST` (`"id":null` if no valid `id`), including
   a malformed `seq` or `mac` (wrong type, `seq` < 1; the connection stays
   open), or `UNSUPPORTED_VERSION`.
4. After login: `seq` or `mac` missing, a `mac` that is not 64 lowercase hex,
   a wrong `mac` or a non-increasing `seq` → `REPLAY_DETECTED`, then close;
   session over → `SESSION_EXPIRED`, then close; device revoked →
   `UNAUTHENTICATED`, then close (§1 close codes).
5. Unknown method → `METHOD_NOT_FOUND`.
6. Before login, a method other than those allowed pre-login (§4.3) →
   `UNAUTHENTICATED`.
7. The method's capability is not supported → `CAPABILITY_UNSUPPORTED`.
8. The session lacks the method's scope → `PERMISSION_DENIED` (except
   self-revocation, §4.2).
9. The capability is not available → `CAPABILITY_UNAVAILABLE`.
10. The method runs: invalid `params` → `INVALID_REQUEST`; then the method's
    own errors (`NOT_FOUND`, `CONFLICT`, `BACKEND_ERROR`, `INTERNAL`, ...);
    `DEADLINE_EXCEEDED` when the answer cannot be given in time (§2). For
    `auth.pair.begin`, `auth.pair.complete` and `auth.login` the order is:
    no secure randomness (§4.5) → `CAPABILITY_UNAVAILABLE`; then
    (`auth.pair.complete`, `auth.login`) the remote address is over the
    failed-authentication limit (§4.3) → `RATE_LIMITED`; then invalid
    `params` → `INVALID_REQUEST`; then `CONFLICT`, `NOT_FOUND`,
    `UNAUTHENTICATED`. Draft 1.2, `auth.pair.begin` only, after `CONFLICT`:
    over the limit of codes on the screen (§10.7) → `RATE_LIMITED`; then no
    channel takes the code → `CAPABILITY_UNAVAILABLE`.

Support comes before scope: a client must not ask the user to pair again with
more scopes for something the provider does not implement.

## 4. Security

### 4.1 Scopes
`READ_SYSTEM`, `READ_LIBRARY`, `READ_TELEMETRY`, `READ_DIAGNOSTICS`,
`MEDIA_STREAM`, `MEDIA_EXPORT`, `MANAGE_PLUGINS`, `MANAGE_PROFILES`,
`MANAGE_JOBS`, `ADMIN_OPERATIONS`. Draft 1.2 (§10): `READ_FILES`,
`READ_KERNEL_LOG`, `NOTIFY_CONSOLE`, `READ_DISCOVERY`, `PAIR_REMOTE_PLAY`.

Default grant by `client_kind`:
- `tv`: `READ_SYSTEM`, `READ_LIBRARY`, `READ_TELEMETRY`, `READ_DIAGNOSTICS`, `MEDIA_STREAM`.
- `desktop`: the above plus `MEDIA_EXPORT`, `MANAGE_PROFILES`, `MANAGE_JOBS`.
- `MANAGE_PLUGINS` and `ADMIN_OPERATIONS` are never granted by default; the user
  must approve them during pairing through the provider. A provider that has
  no way to ask never grants them. Draft 1.2: `READ_KERNEL_LOG` is privileged
  in the same way (the kernel log is system-wide; redaction v1 is only a floor),
  and so is `PAIR_REMOTE_PLAY` (it lets a device register for Remote Play, §10.8).
- Draft 1.2: `READ_FILES`, `NOTIFY_CONSOLE` and `READ_DISCOVERY` are **opt-in**: in no
  default, granted to either kind only when `requested_scopes` names them,
  and need no approval.
- Draft 1.2: §10.4 defines one way to approve: the provider shows the
  pairing code on the console's screen only, and entering it is the approval.
- `requested_scopes` absent or empty requests the default grant. Otherwise the
  request is the known names in it: names a 1.0 server does not know (from a
  newer minor) are ignored, not an error, so a list of only unknown names
  requests no scope. The grant is never more than requested and approved:
  for the non-privileged scopes the kind's default set (plus the opt-in
  scopes) is the ceiling (a `tv` client that asks for `MANAGE_JOBS` does not
  get it); a privileged scope needs the user's approval (above).
- Clients request only the scopes they need (§4.5).

### 4.2 Pairing
1. `auth.pair.begin` `{client_name, client_kind, requested_scopes[], client_nonce}`
   → `{pairing_id, expires_in_ms}`. `client_nonce` is 32 lowercase hex chars.
   The provider presents a 6-digit code and the client name on its **local
   output channel**, outside this protocol. Only someone with local access to
   the console, or to the machine that loaded the payload, can read that
   channel; no other network peer can (never klog, never a network log
   service). For the NOVA Runtime v1 it is the payload's own output (e.g. the
   terminal of the loader on the PC that sent it), not the TV screen; L3 (§4.4)
   says what that means on a LAN. Draft 1.2: a provider with a screen may show
   the code there instead (§10.4, §10.7), and the result says where it is
   (`code_shown_on`). Clients tell the user to look where the result says and
   promise neither place before they have it.
   `client_name` is 1..64 code points of untrusted text from a peer that has
   not logged in. The display-safe rule removes control characters
   (U+0000–U+001F, U+007F–U+009F) and bidirectional formatting characters
   (U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069) (NOVA-SDK:
   `nova::protocol::display_safe`). A server MUST either reject a `client_name`
   that contains such a character (`INVALID_REQUEST`) or clean it with that
   rule before it stores it (a name left empty → `INVALID_REQUEST`). Every name
   a server republishes (`device.connected`, `sessions.list`,
   `auth.devices.list`) is therefore already clean. Clients still apply the
   rule before they display or log a name.
   At most one pending pairing: `auth.pair.begin` while another one is pending
   → `CONFLICT` with `details.retry_after_ms`, the pending pairing's remaining
   lifetime. A pending pairing ends when it completes, after 3 failed
   completions, after 120 s, or when the connection that began it closes.
2. `auth.pair.complete` `{pairing_id, proof}` where
   `proof = hex(HMAC-SHA256(key=code_ascii, msg="nova-pair|" + pairing_id + "|" + client_nonce))`
   → `{device_id, device_secret (64 hex), granted_scopes[]}`.
   `auth.pair.complete` is only accepted on the connection that sent
   `auth.pair.begin`; on any other connection the `pairing_id` is unknown
   (`NOT_FOUND`). An unknown or expired `pairing_id` → `NOT_FOUND`, which does
   not count toward the failed-authentication limit (§4.3); only a wrong proof
   for a live pairing does.
3. The client stores `device_id` + `device_secret` in secure storage (§4.5).
   The secret is never sent again. `auth.devices.list` and `auth.devices.revoke`
   need `ADMIN_OPERATIONS`, except that a session may revoke **its own device**
   (`device_id` = the device it logged in as) without it. Capability
   `auth.devices` is supported and available on every v1 server, so an app's
   "unpair" works on every provider. A provider may also offer a local way to
   revoke (L4, §4.4).
   `auth.devices.revoke` `{device_id}` → `{revoked: device_id}` (the revoked
   device's id as a string). The server sends the `auth.devices.revoke`
   response first. Then every connection of the revoked device, including the
   requesting one, gets an unsolicited `UNAUTHENTICATED` error with `"id":null`
   and is closed (1008, `revoked`). A client that receives it stops
   reconnecting with those credentials.

### 4.3 Login and per-message integrity
- On WebSocket open the server sends a `hello` event:
  `payload: {server_nonce (32 hex), bridge_version, bridge_release?, protocol_versions:["1.0"], provider}`.
  If its secure random source fails, the server still sends the hello, with
  a placeholder `server_nonce` of 32 `0` characters. It never accepts
  `auth.login` on such a connection, and the `auth.*` methods answer
  `CAPABILITY_UNAVAILABLE` (retryable) there (§4.5).
- `bridge_release` (optional, added after `bridge_version`, which keeps its
  meaning) is the full version of the build that runs, the same string in the
  hello and in `system.getInfo`, before login too. One of three forms, at most
  32 characters, no leading `v` and no leading zeros (`X`, `Y`, `Z` up to 5
  digits, `N` from 1 and up to 9 digits):
  - `X.Y.Z` or `X.Y.Z-dev.N`: that release, tagged `v` + the string;
  - `X.Y.Z-local`: a build that is not a release. It is neither older nor newer
    than any release, and never official.

  It only informs: it is not authenticated, and permissions, compatibility and
  security never depend on it (`protocol_versions` and the capability manifest
  do that). A client treats any other value as absent, never as an error. The
  NOVA Runtime's v0.1.0-dev.1 and v0.1.0-dev.2 do not send it; absent, the
  release is not known, which is not the same as out of date. To compare two
  releases: `X`, `Y`, `Z` as numbers, then `N` as a number (`dev.2` before
  `dev.10`); a `-dev.N` comes before the `X.Y.Z` of the same numbers.
- `auth.login` `{device_id, client_nonce (32 hex), proof}` with
  `proof = hex(HMAC-SHA256(device_secret, "nova-login|" + server_nonce + "|" + client_nonce))`
  → `{session_expires_in_ms, granted_scopes[], capabilities: <manifest>}`.
  (Clarification: `capabilities` here is the array of Capability objects, i.e.
  the same array as `system.getCapabilities().capabilities`.)
  One login per connection: `auth.login` on a connection that is already
  logged in (a signed request like any other) → `CONFLICT` (after the params
  check, §3.1). A new session needs a new connection, hence a new
  `server_nonce`.
- Between sending `auth.login` and receiving its response, a client sends
  nothing else on that connection (NOVA-SDK holds such calls until the
  response, then signs them if the login succeeded). A server starts a
  connection's requests in the order received; their responses may complete
  out of order. `auth.login` is the exception: it completes before any later
  request on that connection is checked, so a request that arrives after a
  successful `auth.login` is checked as signed, with that login's session
  key.
- `session_key = HMAC-SHA256(device_secret, "nova-session|" + server_nonce + "|" + client_nonce)`.
- Byte conventions: every HMAC message is the UTF-8 bytes of the string shown.
  `device_secret` is a 64-character lowercase hex string; wherever it is an HMAC
  key, the key is the **32 bytes it decodes to**, never its 64 ASCII
  characters. The pairing-code key is the 6 ASCII digits. `session_key` is the
  raw 32-byte HMAC output and is used as raw key bytes. Every `hex(...)` is
  lowercase. Appendix A gives the expected values, including the wrong value a
  client gets if it uses the ASCII hex as the key.
- Every later request carries `seq` (an integer of at least 1, strictly
  greater than the previous request's `seq` on the same connection; gaps are
  allowed; the first signed request may carry any `seq` of at least 1, and
  clients start at 1) and `mac`. Canonical form: `mac` is the **last member of the top-level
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
  A missing `seq` or `mac`, a `mac` that is not 64 lowercase hex, a wrong
  `mac` or a non-increasing `seq` → `REPLAY_DETECTED`, and the connection
  closes (1008, `replay`).
- Session expiry: a session lasts `session_expires_in_ms` from login (1 h on
  the NOVA Runtime). At expiry the server stops delivering events to the
  connection, sends an unsolicited error `{"id":null, code SESSION_EXPIRED}`,
  publishes `session.ended` and closes the connection (1008, `expired`). A
  signed request that the server reads after the lifetime, before it has done
  so, is not executed: it gets `SESSION_EXPIRED` with its own `id`, followed by
  the same close. Clients log in again on a new connection (NOVA-SDK does this
  automatically when it has the device credentials); a client may do so before
  `session_expires_in_ms` to avoid the gap.
- Revocation closes all of that device's connections, each after an id-null
  `UNAUTHENTICATED` (§4.2).
- Pre-login only `auth.pair.begin`, `auth.pair.complete`, `auth.login` and
  `system.getInfo` (reduced: no firmware/provider details) are allowed.
- Rate limits: 20 requests/s per connection (burst 40); 5 failed
  authentication attempts (`auth.login`, or `auth.pair.complete` with a wrong
  proof for a live pairing) per minute per remote address; further attempts get `RATE_LIMITED`
  with `retry_after_ms`. The remote address is the peer's IP address, without
  the port; for IPv6, its /64 prefix.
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
  alone. A client never deletes its stored credentials, and never starts a
  pairing, because of an error alone (an `UNAUTHENTICATED` or
  `SESSION_EXPIRED` can be forged): only after its own successful
  self-revocation, or on a user action.
- **L3: on the NOVA Runtime v1 the pairing code crosses the LAN.** Its local
  output channel is the payload's stdout, which payload loaders forward to the
  connection that sent the payload, so the code travels in cleartext over the
  LAN while that connection is open. Anyone who can observe that connection
  (the same observer as in L1) can begin a pairing, read the code and complete
  it without the user doing anything. Guidance: enable LAN access only on a
  trusted network, and close the loader connection when you are not pairing
  (the NOVA Runtime then refuses to pair or, draft 1.2, shows the code on the
  TV only, so that it does not cross the LAN: §10.7).
- **L4: revoking one other device may be impossible.** A provider that cannot
  ask the user never grants `ADMIN_OPERATIONS`, and a local way to revoke is
  optional. On such a provider (the NOVA Runtime v1 on consoles) a lost phone
  or TV box can only be revoked by itself. Recovery then means resetting all
  pairings; the provider documents how.
- **L5: device secrets at rest on the server.** The server keeps every
  `device_secret` in recoverable form, because it needs it for the HMAC
  checks. Anything with filesystem access to the console can read them,
  including an activator's FTP server or another LAN file service, and can then
  log in as every paired device. Servers use the most restrictive storage
  available, outside every directory that is served by default. Users: do not
  run an open FTP (or other file) service while LAN access is enabled, and
  reset all pairings after an exposure.
- **L6: pairing and connection slots can be held by a LAN peer.** There is
  one pending pairing per server (§4.2) and a fixed connection limit (§1);
  draft 1.2 adds a limit of codes on the screen for all addresses (§10.7).
  Without logging in, a peer can begin a pairing again each time the previous
  one expires, so nobody else can pair, and 8 peers that reconnect after each
  `idle` close can keep a server with the minimum limit full. Both are known
  limitations of v1: the bounds (120 s pairing lifetime, 30 s idle timeout,
  `Retry-After`) limit the cost of the attack, not its effect. Recovery is to
  disable LAN access, or find and remove the peer.
- What v1 does about it: it assumes a **trusted LAN**; the Bridge binds to
  `127.0.0.1` unless LAN access is enabled in the NOVA configuration (§1);
  online guessing is limited (3 wrong proofs cancel a pairing, which also
  expires after 120 s; 5 failed authentication attempts per minute per IP
  address or IPv6 /64, §4.3); pairing needs the code from the provider's local
  output channel (§4.2), which protects only as long as that channel stays
  local (L3), or from its screen (§10.7); scopes are minimal by default (§4.1); devices can be revoked
  (§4.2, L4).
- TLS (or an authenticated key exchange for pairing) is deferred to a later
  protocol version. It is not part of v1.
  [PROTOCOL_V2_DRAFT.md](PROTOCOL_V2_DRAFT.md) is a draft of that version
  (encrypted records, and pairing without the offline search of L1), for
  independent review; no runtime implements it.

### 4.5 Implementation requirements (security)
- **Randomness fails closed.** Every `server_nonce`, `client_nonce`, pairing
  code, `pairing_id` and `device_secret` comes from a cryptographically secure
  random source. If it fails, the peer produces none of them and never falls
  back to a weaker source: a server still sends the hello with the placeholder
  `server_nonce` (§4.3), never accepts `auth.login` on that connection, and
  answers `auth.pair.begin`, `auth.pair.complete` and `auth.login` with
  `CAPABILITY_UNAVAILABLE` (retryable); a client sends no pairing or login
  request (NOVA-SDK fails the call locally).
- **Local by default.** The Bridge listens on `127.0.0.1` until LAN access is
  enabled (§1).
- **Minimal scopes.** Defaults are per `client_kind` (§4.1); privileged scopes
  need approval; clients request only what they need.
- **Secrets.** `device_secret` lives in secure storage on the client and is
  sent once (§4.2). Secure storage means the OS credential store where there
  is one (an Android Keystore-wrapped key, the Apple Keychain, Windows DPAPI,
  libsecret), otherwise a file readable only by the user. The secret is
  excluded from backup and sync, and deleted on unpair. On the server: L5
  (§4.4). Proofs and macs are compared in constant time (§4.3). Secrets,
  proofs, codes and macs are never logged (§4.3).
- **Untrusted text.** `client_name` is cleaned before display or logging
  (§4.2).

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
| `auth.devices.list` | `ADMIN_OPERATIONS` | `auth.devices` | always supported and available (§4.2) |
| `auth.devices.revoke` `{device_id}` | `ADMIN_OPERATIONS` (own device: none) | `auth.devices` | `{revoked: device_id}` (§4.2) |
| `system.getInfo` | `READ_SYSTEM` | `system.info` | `{bridge_version, bridge_release?, protocol_version, platform: ps4\|ps5\|host, firmware?, provider:{id,name,version}}`; `bridge_release`: §4.3 |
| `system.getStatus` | `READ_SYSTEM` | `system.status` | `{uptime_ms, connections, lan_enabled}` |
| `system.getCapabilities` | `READ_SYSTEM` | `system.capabilities` | §5 |
| `system.getHealth` | `READ_SYSTEM` | `system.health` | `{status: ok\|degraded\|failing, checks:[{id,status,message}]}` |
| `games.getActive` | `READ_LIBRARY` | `games.active` | `{title_id, name, started_at: string\|null}` or `null` |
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
| `jobs.get {job_id}` / `jobs.list` | `READ_SYSTEM` | `jobs` | `result` only with the starting method's scope (§7) |
| `jobs.cancel {job_id}` | `MANAGE_JOBS` + the starting method's scope (§7) | `jobs` | may answer `running`: wait for `job.cancelled` (§7) |
| `files.roots` | `READ_FILES` | `files.read` | **draft 1.2** (§10.1) |
| `files.list {root, path?, cursor?, limit?}` | `READ_FILES` | `files.read` | **draft 1.2**; paginated, `limit` ≤ 200 |
| `files.stat {root, path?}` | `READ_FILES` | `files.read` | **draft 1.2** |
| `klog.read {cursor?, limit?}` | `READ_KERNEL_LOG` | `klog.read` | **draft 1.2** (§10.2); a tail, not a page |
| `console.notify {text}` | `NOTIFY_CONSOLE` | `console.notify` | **draft 1.2** (§10.3); a plain on-screen notice |
| `discovery.probe` | `READ_DISCOVERY` | `discovery.probe` | **draft 1.2** (§10.5); a fixed list, redacted on the console |
| `storage.getSpace {disk}` | `READ_TELEMETRY` | `storage.space` | **draft 1.2** (§10.6); `disk` is a name from a fixed list, never a path |
| `remoteplay.users` | `PAIR_REMOTE_PLAY` | `remoteplay.users` | **draft 1.2** (§10.8); the users signed in now and their account ids |
| `remoteplay.register.begin` / `remoteplay.register.end` | `PAIR_REMOTE_PLAY` | `remoteplay.register` | **draft 1.2** (§10.8); a Remote Play registration PIN |

There is no shell, memory, process-control or arbitrary-path method, and there
will not be one in the public API.

## 7. Jobs

`{job_id, kind, state: queued|running|completed|failed|cancelled, progress: 0..1,
phase, created_at, updated_at, result?, error?}`. Events `job.started`,
`job.progress`, `job.completed`, `job.failed`, `job.cancelled` carry the job
object as payload with `correlation_id = job_id`. A repeated
`idempotency_key` for the same method within 10 min returns the same job.

Jobs are global: a session with `READ_SYSTEM` sees the state of every job
(`jobs.get`, `jobs.list`, `job.*` events), whichever device started it. A
job's `result` is included only for sessions that hold the scope of the method
that started it (`MANAGE_PLUGINS` for `plugins.setEnabled`,
`READ_DIAGNOSTICS` for `diagnostics.getReport`); other sessions get the job
without `result`. `jobs.cancel` needs `MANAGE_JOBS` and that scope, otherwise
`PERMISSION_DENIED`.

`jobs.cancel` answers the job as it is at that moment, without waiting for it to
end:
- `cancelled`: it had not started, or it stopped at once. `job.cancelled` is
  sent too.
- `running`: the job was told to stop and has not stopped yet. It then always
  ends as `cancelled`, with one `job.cancelled`, even if its work finished in the
  meantime (unless the provider itself ends first). A repeated `jobs.cancel`
  before that gets the same answer.
- `CONFLICT`: the job had already ended (`completed`, `failed` or `cancelled`),
  and stays so.

So an answer `running` is not the end: a client waits for `job.cancelled`, or
asks `jobs.get` until the state is `cancelled`, and sets its own limit for that
wait (nova-conformance waits 30 s, `--job-timeout-ms`). What the job did before
it stopped is not undone. If the provider crashes before the job has stopped, the
cancellation is lost with it: after a restart, a job of a kind that the provider
resumes (NOVA: `plugins.setEnabled`) runs again, and any other is `failed`.

`result` by kind: `plugins.setEnabled` → `{id, enabled, effective: "next_load"}`;
`diagnostics.report` → an object whose members are provider-defined in 1.0
(clients show it, they do not depend on its members).

## 8. Events (v1.0)

`hello`, `device.connected`, `device.disconnected`, `game.launching`,
`game.started`, `game.exited`, `plugin.loaded`, `plugin.failed`,
`session.started`, `session.ended`, `storage.changed`,
`system.warning`, `system.health_changed`, `job.*`, `update.completed`;
draft 1.2: `files.roots_changed`.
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
- `job.*`: the job object (§7), without `result` for a subscriber that lacks
  the scope of the method that started the job.
- `update.completed` `{version}`: a NOVA update was installed (when it takes
  effect is up to the provider).
- `files.roots_changed` `{}` (draft 1.2): a files root became available or
  unavailable (for example a USB drive), or the free space of an available
  root moved by at least 64 MiB since the last event (§10.1); re-read
  `files.roots`. Not the same as `storage.changed`, which is about the
  provider's own storage.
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

A next major version is drafted, for independent review only and with no
runtime, in [PROTOCOL_V2_DRAFT.md](PROTOCOL_V2_DRAFT.md); a 1.x receiver never
sees it unless it asks for it (`protocol_versions`).

## 10. Draft 1.2: read-only files, kernel-log relay, console notices, on-screen approval, discovery probe, free disk space, pairing on the screen, Remote Play registration

**Draft, not released, needs a hardware test.** Additive to 1.0 (§9): a 1.0
client never sees these names unless it asks for them, and a server without
them answers `METHOD_NOT_FOUND`. The wire `version` stays `"1.0"` until 1.2 is
released. Nothing here is frozen. §4.2 is unchanged except for one optional result
member (§10.4) and for where the code may be shown (§10.7), and the only new privileged scopes (`READ_KERNEL_LOG`, `PAIR_REMOTE_PLAY`) follow
the existing rule that a provider with no way to ask never grants it.

Capabilities (§5): `files.read` (`READ_FILES`) and `klog.read`
(`READ_KERNEL_LOG`), each with `limitations` strings that say what the
provider can and cannot do; `events.files.roots_changed` (`READ_SYSTEM`);
`console.notify` (`NOTIFY_CONSOLE`); `discovery.probe` (`READ_DISCOVERY`);
`storage.space` (`READ_TELEMETRY`); `remoteplay.users` and
`remoteplay.register` (`PAIR_REMOTE_PLAY`).
Their `version` is `"1.2"`. Check order is §3.1 as for every method:
`CAPABILITY_UNSUPPORTED` before `PERMISSION_DENIED`, which comes before any
params check.

### 10.1 Files (metadata only)

There is still no arbitrary-path method (§6): every path is relative to a
**root** the provider chose and announces. Roots are read-only in 1.2, and no
file content travels: file bytes wait for a transfer decision (§1: no binary
data, 256 KiB per message).

- `files.roots` → `{roots: [{id, available, writable, free_bytes?}]}`. `id` is
  1..64 characters; `writable` is `false` in 1.2; `available` is `false` while
  the root cannot be reached (a drive not inserted, or not visible to the
  provider). `free_bytes` is an integer when known, only for an available
  root.
- Event `files.roots_changed` `{}` (§8): published when a root's `available`
  changes, when `free_bytes` of an available root appears, disappears or
  differs by at least 64 MiB (67108864 bytes) from the value at the last
  event, at most once per root and provider check (NOVA checks every 5 s). Small
  changes do not repeat the event; a client that shows free space re-reads
  `files.roots` when it needs the exact value.
- `path`: absent, `null` or `""` means the root itself. Otherwise at most 1024
  code points of segments joined by single `/`; no empty segment, no `.` or
  `..`, no segment over 255 bytes, no leading or trailing `/`, no backslash,
  and no character the display-safe rule of §4.2 removes. Anything else is
  `INVALID_REQUEST` (NOVA-SDK: `nova::protocol::is_valid_files_path`).
- A provider never follows a symbolic link. A path that names a missing
  entry, passes through a symbolic link, lies in an area the provider hides
  (its own data, other homebrew's secrets, system trees) or resolves outside
  the root is `NOT_FOUND`; the error does not say which.
- Root errors, after the params check: unknown `root` → `NOT_FOUND`; a root
  that is not available now → `CAPABILITY_UNAVAILABLE` (retryable).
- A drive may never answer (as in §10.6). Each `files.list` and `files.stat`
  gets its answer or `CAPABILITY_UNAVAILABLE` about 2 s after it arrived. That
  answer is about the request only and does not change the root: the root
  becomes `available: false` when the provider's own check of it gets no answer
  either (NOVA checks every 5 s and waits 2 s, so up to about 7 s later), and
  stays so until a later check is answered. Until then the root is still
  `available: true` and each further request waits its own 2 s. The check goes
  ahead of the requests that wait for the drive, so many requests do not make a
  drive that answers unavailable; it waits only for the one read in progress, so
  a single read of over 2 s may.
  The wait is per root: it delays no other root and no other method, on the same
  connection either, so the answers may come out of order (§4.3). `files.roots`
  never waits: it answers what the last check saw.
- Entry = `{name, type: dir|file|symlink|other, size?, mtime?}`. `size` (bytes)
  is given for files; `mtime` is an ISO-8601 UTC timestamp. For the root itself
  `name` is `""`.
- `files.list {root, path?, cursor?, limit?}` → a page (Appendix B) of the
  entries of a directory, sorted by name (byte order). Listing something that
  is not a directory, including a symbolic link, is `NOT_FOUND`. Entries whose
  name is not valid UTF-8 or contains a character §4.2 removes, and entries in
  hidden areas, are left out. The cursor is a position: entries added or
  removed between pages may be skipped or repeated. A provider that reads only
  part of a very large directory adds `truncated: true` to the page; the entries
  it did not read are then not listed on any page.
- `files.stat {root, path?}` → one Entry. A symbolic link is reported as
  `type: "symlink"` (the link itself; its target is never read or shown).

### 10.2 Kernel log relay

- `klog.read {cursor?, limit?}` → `{items: [{ts, text}], next_cursor, lost?, redaction?}`.
  The provider keeps a bounded buffer of recent kernel-log lines; NOVA fills it
  as a client of the activator's own klog service and never opens the kernel
  log device itself, so it takes no lines away from the user's tools. The
  capability is unavailable (`CAPABILITY_UNAVAILABLE`, retryable) while that
  service is off.
- A tail, not an Appendix B page: `next_cursor` is always a string; read again
  with it to get the lines that arrived since. Without `cursor` the read starts
  at the oldest line kept. `limit` is 1..200 (default 50); a server may return
  fewer items to stay under 256 KiB.
- `lost`: lines dropped from the buffer between `cursor` and the first item
  (the buffer overflowed); absent or 0 when none.
- A cursor that is malformed, from an earlier run of the provider, or ahead of
  the newest line → `INVALID_REQUEST`; read again without one.
- `ts` is when the provider received the line (ISO-8601 UTC). `text` is one
  line without its line break, made valid UTF-8.
  With `redaction: "v1"` the provider ran each line through redaction v1
  (§10.5) **before keeping it**: display-safe, tags for accounts, addresses,
  paths, long hex runs and serial-like words, at most 256 code points; a line
  over 1024 code points is kept as `<withheld>`. Without `redaction` (a
  provider from before this rule) the lines are only display-safe and may be
  cut to a provider limit. Either way the content is system-wide (other
  programs' output) and the rule is a floor, not a guarantee, so the scope
  stays privileged; `diagnostics.getLogs` stays the redacted log of the
  provider itself.
- Limits, for a provider that sends `redaction: "v1"`: it keeps at most 2000
  lines (older ones are dropped and counted in `lost`), a reply stays under
  256 KiB, and while the activator's service is off it tries to connect at
  most once every 5 s. Reading never makes the provider open the kernel log
  device, and it never writes to the service.
- No event: a client polls.

### 10.3 Console notices

A short plain-text notice on the console's screen, for an app's own events
(for example "transfer finished"). It changes no console state, so its scope
needs no approval, but it is opt-in: `NOTIFY_CONSOLE` is in no default.

- `console.notify {text}` → `{}`. `text` is 1..120 code points (counted
  before cleaning).
- The provider shows exactly `NOVA (<client_name>): <text>`, or
  `NOVA: <text>` when the name is left out (below): both parts made
  display-safe (§4.2), the text without leading or trailing spaces
  (U+0020). A text with nothing displayable left → `INVALID_REQUEST`.
- The text is data: a provider never uses it as a format string, on the
  console or in a log. `%s` is shown as `%s`.
- Nothing private: the text made as above → `INVALID_REQUEST` when redaction
  `v1` (§10.5) would change it (an account, a MAC, IPv4 or IPv6 address, a
  path, a long hexadecimal run, a serial-like word) or when it has a run of
  exactly six ASCII digits (a pairing code). It is a floor, not a reason to
  send such text and see. The error never repeats the text; a provider's log
  keeps its length only.
- The same check applies to the display-safe `client_name`. A name that does
  not pass it, or has nothing displayable left (empty, or only U+0020), is
  left out whole; the notice is never refused because of the name, and the
  result does not say that it was left out. Any other name is shown as it is,
  `(`, `)` and `:` included ("Living room (TV)"): the prefix is a label, not
  something to parse, and it is the name the user saw when pairing.
- `protocol/testvectors/notice-v1.json` has the cases (NOVA-SDK:
  `nova::protocol::notice_text`); the `NOVA (` or `NOVA: ` at the start,
  which no client can change, keeps a client's text apart from the system's
  own messages and from the pairing code.
- At most 3 notices per device and 6 for the whole console in any 60 s,
  counted by the provider; a new connection, forgetting a device or pairing
  it again does not reset the console's count. The next one, or one while the
  provider is still handing the previous one to the console, →
  `RATE_LIMITED` with `details.retry_after_ms`, after every other check. A
  notice that was refused, or that the console's call returned an error for,
  does not count.
- `{}` means the provider accepted the notice and the console's notification
  call returned no error. A call that returns one, or does not return in a
  few seconds, → `BACKEND_ERROR`; the provider goes on, and can still show
  its own messages (the pairing code). There is no delivery acknowledgement:
  whether it shows (during a game, with notifications silenced) is up to the
  console. A provider with no screen now answers `CAPABILITY_UNAVAILABLE`.
- Never a confirmation: a notice returns no answer from the person at the
  console. It is visible to anyone watching the screen, Remote Play or a
  broadcast, so clients put nothing private in it.
- No event.

### 10.4 Approval by an on-screen code

The way a provider with a screen approves a privileged scope (§4.1) at
pairing. Only a person who can see the console's screen can approve; reading
the provider's output channel (§4.2) is not enough.

- When `requested_scopes` names a privileged scope and the provider offers
  this approval, it shows the pairing code, the client name and the
  privileged scopes asked for **on the console's screen only**, not on its
  output channel. The `auth.pair.begin` result says so with
  `code_shown_on: "screen"`; otherwise `"output"`. A 1.0 server omits the
  member, which means `"output"`.
- A correct `auth.pair.complete` proof for such a pairing is the approval:
  `granted_scopes` then includes the privileged scopes requested (still never
  more than requested, §4.1). Attempts, expiry and the failed-authentication
  limit are those of §4.2.
- A provider grants a privileged scope only after an approval on the console
  itself. A code shown on the output channel never approves one; a provider
  without this approval (or another console-local one) never grants them.
- If the screen cannot take the code now, `auth.pair.begin` answers
  `CAPABILITY_UNAVAILABLE` (retryable): the code is never sent elsewhere
  instead.
- Clients tell the user to look at the TV when `code_shown_on` is
  `"screen"`. Risks: anyone who sees the screen (in the room, through Remote
  Play or a broadcast) can read the code while it is pending; a screen that
  does not show it (notifications off, during a game) makes approval fail
  closed.
- The limit of codes on the screen (§10.7) covers these codes too.

### 10.5 Discovery probe (per-firmware evidence)

A read-only snapshot of a fixed list of facts about the running system, so
that compatibility work can be based on evidence per console and firmware
(which sysctl keys exist, what the temperatures read, whether a title runs)
instead of guesses. **Off by default** on a console: a provider offers it
only after its user turns it on, and `READ_DISCOVERY` is opt-in (in no
default). Values are redacted **by the provider, before they leave the
console**; a client never receives the raw value.

- `discovery.probe {}` → `{redaction: "v1", items: [{key, status, value?}]}`.
  `items` holds every key of the table below exactly once, in this order,
  and no other key. `status` is `ok` (the value is given), `missing` (no
  such value here: the key does not exist on this console or firmware, or the
  provider has no source for it; the capability's `limitations` say which
  sources it has), `unavailable` (reading it failed
  now) or `withheld` (the provider does not give it: over the input limit,
  not valid UTF-8, or a title id that does not match its pattern). `value`
  is present only with `ok`.
- Keys and value types:

  | Key | Type | Meaning |
  |---|---|---|
  | `firmware` | string | the firmware version, as in `system.getInfo` |
  | `sysctl.kern.ostype` | string | |
  | `sysctl.kern.osrelease` | string | |
  | `sysctl.kern.osreldate` | integer | |
  | `sysctl.kern.version` | string | build line; redaction removes the build host and paths |
  | `sysctl.hw.model` | string | |
  | `sysctl.hw.machine` | string | |
  | `sysctl.hw.ncpu` | integer | |
  | `sysctl.hw.physmem` | integer | bytes |
  | `sysctl.hw.pagesize` | integer | bytes |
  | `temperature.cpu` | number | °C, measured (not estimated) |
  | `temperature.soc` | number | °C, measured (not estimated) |
  | `title.running` | boolean | a title is in the foreground |
  | `title.id` | string | `^[A-Z]{4}[0-9]{5}$` only; never the title's name |

  `sysctl.*` are read by name and never written; no other sysctl is read for
  this method.
- Redaction `v1`, for every string value (`title.id` is checked against its
  pattern instead): a value that is not valid UTF-8 or is over 1024 code
  points is `withheld`. Otherwise: display-safe (§4.2), then each of these
  ASCII patterns, in order, is replaced everywhere by its tag:

  1. `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+` → `<account>`
  2. `\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b` → `<mac>`
  3. `\b[0-9]{1,3}(?:\.[0-9]{1,3}){3}\b` → `<ipv4>`
  4. `\b[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){7}\b` → `<ipv6>`
  5. `(?:[0-9A-Fa-f]{1,4})?(?::[0-9A-Fa-f]{1,4})*::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?` → `<ipv6>`
  6. `(^|[ =:("'])/[^ "')]*` → the first character kept, then `<path>`
  7. `\b[0-9A-Fa-f]{16,}\b` → `<hex>`
  8. `\b(?=[A-Za-z0-9]*[0-9])(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{10,}\b` → `<id>`
     (serial numbers, account and device ids)

  then the result is cut to 256 code points. `\b` is the ASCII word boundary.
  The patterns define the result as a backtracking engine (ECMAScript, or
  Python's `re` with `re.ASCII`) gives it with replace-all; an implementation
  should not run a regex engine on console data (NOVA-SDK uses a linear
  scanner per pattern, checked against Python's `re` by the vectors).
  For the values in the vectors, applying the rule again changes nothing;
  `nova-conformance` uses that as a check on what a provider sends.
  `protocol/testvectors/redact-v1.json` has the cases (NOVA-SDK:
  `nova::protocol::redact_evidence`; `verify_redact.py` recomputes them).
  The rule removes more than it must (for example a long revision number);
  it is a floor, and a provider may withhold more, never less.
- At most one probe per device in any 10 s; the next →
  `RATE_LIMITED` with `details.retry_after_ms`, after every other check.
- What it never gives: names of titles, users or accounts, the console's
  serial number, network addresses, files or paths, or any value outside the
  table. It changes nothing on the console.
- No event.

### 10.6 Free disk space

How much room a disk of the console has, for example before an app sends it a
game. **Off by default** on a console: a provider offers it only after its user
turns it on (`storage.space` is otherwise `supported: false`, with a limitation
that says how). The scope is `READ_TELEMETRY`, which the defaults of §4.1
include, so a device that is already paired needs no new pairing.

- `storage.getSpace {disk}`. `disk` is exactly one of `internal`, `external`,
  `usb0`, `usb1`, `usb2`, `usb3`, `usb4`, `usb5`, `usb6`, `usb7` (NOVA-SDK:
  `nova::protocol::is_valid_disk_name`). Anything else (another string, a path,
  another type, absent) is `INVALID_REQUEST`, and the error does not repeat
  what was sent. The provider alone maps a name to a place: a client cannot
  send a path and no answer has one.
- The disk is there → `{disk, available: true, free_bytes, total_bytes}`. Both
  are integers in bytes, 0 ≤ `free_bytes` ≤ `total_bytes` ≤ 2^63−1; a client
  reads them as 64-bit integers. `free_bytes` is what is left without the
  system's own reserve, so it may be less than the console's settings show; 0
  means that the disk is there and full.
- The disk is not there → `{disk, available: false}`, with neither number, for
  `external` and `usb0`..`usb7` only. A provider never answers 0 for a missing
  disk, and never another disk's numbers. Every console has its `internal`
  disk: it is never `available: false`, and a client treats that answer as a
  protocol error.
- What counts, from one system call about the disk's place, which also says
  where the file system it describes is mounted:

  | | `internal` | `external`, `usb0`..`usb7` |
  |---|---|---|
  | a file system is mounted exactly there | the numbers | the numbers |
  | another file system answers (nothing is mounted there) | `CAPABILITY_UNAVAILABLE` | `available: false` |
  | the place does not exist (`ENOENT`) | `CAPABILITY_UNAVAILABLE` | `available: false` |
  | the call fails in any other way | `CAPABILITY_UNAVAILABLE` | `CAPABILITY_UNAVAILABLE` |
  | the numbers overflow or contradict each other | `CAPABILITY_UNAVAILABLE` | `CAPABILITY_UNAVAILABLE` |

- `CAPABILITY_UNAVAILABLE` is retryable, and the provider goes on serving every
  other method.
- A drive may never answer. Each request gets its answer or
  `CAPABILITY_UNAVAILABLE` about 2 s after it arrived, also the one that started
  the read. The wait is per disk: a drive that does not answer delays no other
  disk and no other method, on the same connection either, so the answers may
  come out of order (§4.3). A provider keeps at most one read per disk, whatever
  clients ask; requests that arrive meanwhile share its answer, and once it ends
  the disk answers again.
- Read-only: nothing on the disk is opened, listed, created or changed.
- No event: a client asks when it shows the value and when its user asks again,
  and at most once a minute by itself.

A client shows the answer only when the manifest has `storage.space`
supported. A provider from before this method does not list the capability and
answers `METHOD_NOT_FOUND`: an ordinary answer, not a failure.

### 10.7 Pairing on the screen while the output is closed

A second app can pair with a provider that is already running, whose output
channel (§4.2) nobody reads any more. For the NOVA Runtime that is the case
once the payload loader's connection is closed. **Not tried on a console yet.**

- When the output channel cannot take the code and the provider has a screen,
  it shows the code and the client name **on the screen only** and answers
  `code_shown_on: "screen"`. While the output takes the code nothing changes.
  Without a screen the answer is `CAPABILITY_UNAVAILABLE`, as before.
- This is no approval. The grant is that of §4.1: the kind's defaults and the
  opt-in scopes asked for. A privileged scope still needs §10.4 (offered by the
  provider, asked for by the client) and is otherwise left out of
  `granted_scopes`. The screen names privileged scopes only when entering the
  code grants them. `code_shown_on: "screen"` therefore does not tell a client
  that it will get a privileged scope: `granted_scopes` does.
- Everything else is §4.2: one pending pairing, 3 attempts, 120 s, bound to its
  connection. The code is in no log, event, error or answer. A code that may
  have reached the output channel, whole or in part, is not used again: the
  screen gets a new one.
- **Limit of codes on the screen**, for every code that goes there (§10.4
  included): at most **3 per remote address** (§4.3) and **6 for the whole
  console** in any **60 s**, on a monotonic clock, counted by the provider and
  not reset by a new connection. Over it `auth.pair.begin` answers
  `RATE_LIMITED` with `details.retry_after_ms`, and no code is made or shown.
  Every code let through counts, whatever becomes of its pairing. Someone who
  mistypes three times and starts again needs two codes. Where a provider also
  repeats an output code on the screen, that repeat counts, and over the limit
  the pairing goes on without it. (NOVA-SDK: `kMaxScreenCodesPerAddress`,
  `kMaxScreenCodesPerConsole`, `kScreenCodeWindowMs`.)
- If the screen refuses the code, or does not answer within 2 s, the pairing is
  dropped and the answer is `CAPABILITY_UNAVAILABLE`; the code is never sent
  another way. The provider goes on serving everything else meanwhile. That a
  screen accepted the code does not prove that a person can see it
  (notifications off, during a game).
- A provider may learn only by writing that nobody reads its output any more.
  The first code after that can still go to the output and say so; the next
  pairing goes to the screen.
- Clients: a 1.0 client works as it is, its user types the six digits that the
  TV shows. A client never starts a pairing again on its own after
  `RATE_LIMITED` or `CAPABILITY_UNAVAILABLE`: each attempt puts a message on
  someone's TV. The wait can be longer than the 30 s of a connection that has
  not logged in (§1), so a later attempt may need a new connection.
- Risks: any peer that reaches the port can now put a code and a name of its
  choice on the TV, within the limit, also after the loader's connection has
  ended. It must still guess: 3 of 1 000 000 per code, so at most 18 guesses a
  minute from many addresses, or 5 from one (§4.3). It can use up the limit or
  hold the pending pairing, so that nobody else pairs (L6). The name can
  imitate another app or a system message, so a user enters only a code that
  their own app has just asked for. Whoever sees the screen, Remote Play or a
  broadcast can read the code while it is pending; using it needs the
  connection that began the pairing.

### 10.8 Remote Play registration

A Remote Play client registers on a console once, with two things that its user
otherwise finds and types by hand: a PIN of 8 digits from the console's settings,
and the 64-bit id of the user's account. With these methods the provider gives
both to a paired app. The registration itself is the console's own and stays
between the client and the console; the Bridge has no part in it. **Off by
default** on a console: a provider offers it only after its user turns it on
(both capabilities are otherwise `supported: false`, with a limitation that says
how). `PAIR_REMOTE_PLAY` is privileged and in no default: on a provider with a
screen only §10.4 grants it. **Not tried on a console yet.**

- `remoteplay.users {}` → `{users: [{user_id, name, account_id?, foreground}]}`:
  the users **signed in now**, at most 16, never the others that the console
  knows. An empty list is an ordinary answer.
  - `user_id`: the console's own number for the user, an integer.
  - `name`: display-safe (§4.2), at most 64 code points; empty when the console
    does not give it.
  - `account_id`: base64 with padding of the 8 bytes of the id, lowest byte first,
    which is what a Remote Play client sends. The id 1 is `AQAAAAAAAAA=`
    (NOVA-SDK: `nova::protocol::encode_account_id`, `is_valid_account_id`).
    `null` when the console says that the user has none (all zero): registering
    for that user would fail, and the app says so. Absent when the console did
    not say. A provider never sends the zero id, and never makes one up.
  - `foreground`: true for the user whose turn it is on the screen, at most one.
    There may be none, on the home screen for example. One source reports that
    the console registers only this user's account and refuses another one that is
    signed in (**needs a hardware test**), so a client with more than one user to
    choose from proposes this one and says so when another is chosen.
- `remoteplay.register.begin {}` → `{pin, expires_in_s}`. `pin` is a **string** of
  8 digits, leading zeros kept; `expires_in_s` is an integer in 1..300.
  - At most **one PIN lives on the console**. It belongs to the device that asked
    and to the session it asked in. A new `begin` of the same device, from any of
    its sessions, invalidates the old PIN and gives another. For another device
    the answer is `CONFLICT` with `details.retry_after_ms`, the rest of the PIN's
    life at most; the first device may have begun again by then.
  - At most **3 per device and 6 for the whole console** in any **60 s**, counted by
    the provider; a new connection resets neither count, and forgetting a device or
    pairing it again does not reset the console's. The next one →
    `RATE_LIMITED` with `details.retry_after_ms`, after `CONFLICT`. Every `begin`
    let through counts, whatever the console answers (NOVA-SDK:
    `kMaxRegistersPerDevice`, `kMaxRegistersPerConsole`, `kRegisterWindowMs`).
  - A `begin` refused with `CONFLICT` or `RATE_LIMITED` leaves things as they were.
    After any other failure a client no longer uses a PIN that it had: a `begin`
    let through ends it, and counts, whatever comes of it.
  - The console shows a notice each time, before the PIN is asked for:
    `NOVA (<client_name>): Remote Play registration started`, with the rule of
    §10.3 for the name, never the PIN. If the screen refuses the notice, or does
    not answer in time, no PIN is made and the answer is `CAPABILITY_UNAVAILABLE`.
    This notice does not count for the limits of `console.notify`.
  - It does not check the accounts: a client calls `remoteplay.users` first.
- `remoteplay.register.end {}` → `{registered: true|false|null}`, from any session of
  the PIN's device. The provider asks the console once whether a device was
  registered (`null`: the console did not say) and invalidates the PIN unless the
  answer is `true`. No PIN of this device lives (never begun, already ended,
  expired) → `NOT_FOUND`.
  - **A client calls it only after its registration handshake has ended**, well or
    badly, or to give up. Asking the console earlier finalises the pending
    registration, and the console then refuses the handshake. For the same
    reason a provider never asks by itself, not even to see whether it is done.
  - A client that has its credentials from the handshake keeps them whatever this
    method answers: `false`, `null` and `NOT_FOUND` do not undo a registration.
  - A client whose `begin` got no answer (`DEADLINE_EXCEEDED`, a timeout) calls it
    too: a PIN may live.
  - `CAPABILITY_UNAVAILABLE` gives the PIN up all the same: the console is told to
    forget it as soon as it answers again.
- A PIN is invalidated on `end`, on a new `begin` of its device, when it expires,
  when the session it was asked for in ends (also by expiry), when its device is
  revoked and when the provider shuts down. If the console makes one after its
  request was given up, it is invalidated at once and goes to nobody. So a client
  keeps the connection open until `end`. Invalidating changes nothing that is
  already registered. It goes before the other console calls that wait. The
  console may refuse it: the provider then tells it again before it asks for the
  next PIN and when it shuts down, and `end` answers as usual.
- Errors, apart from those above:

  | What happened | Answer |
  |---|---|
  | turned off, or this platform has no such function | `CAPABILITY_UNSUPPORTED`; the capability's `limitations` say which (the second, when both are so) |
  | the function was not found on this firmware | `CAPABILITY_UNAVAILABLE`; the capability is `available: false`, with the reason in `limitations` |
  | the console's call does not return in a few seconds, or an earlier one has not returned yet | `CAPABILITY_UNAVAILABLE`; until it returns both capabilities are `available: false`, with the reason in `limitations` |
  | the console's call returned an error | `BACKEND_ERROR` with `details.console_code`, a string `^0x[0-9A-F]{8}$` |

  `remoteplay.users` and `remoteplay.register` are two capabilities because a
  platform may have only the first: the NOVA Runtime on a PS4.
- The provider makes one console call at a time for these methods, and goes on
  serving everything else while it waits.
- **The PIN and the account ids go to the caller only**: in no log, event, job,
  diagnostics, error text or notice, of the provider or of the client. Clients
  also keep user names out of logs, and a client never repeats `begin` on its own:
  each one puts a notice on someone's TV.
- It changes no setting of the console. If Remote Play is turned off in the
  console's settings the registration fails, and the user turns it on there. One
  source reports that newer firmware also has a permission per user, without which
  the registration works and every session is refused (**needs a hardware test**). A
  provider never signs in, activates or changes an account, never disconnects a
  Remote Play session and removes no registered device.
- No event.
- Risks: a device with this scope can register a Remote Play client without
  anybody at the console confirming it again; that is what the on-screen approval
  at pairing allows, and the notice shows when it is used. Revoking the device
  (§4.2) stops new registrations, not the clients already registered: those are
  removed in the console's own settings. **v1 does not encrypt** (§1): whoever can
  read the network's traffic reads the account ids and the PIN, and can register a
  client of their own with them until the PIN is used, ended or expired. So these
  answers need a trusted network, and a client says so before its first `begin`. A
  device that begins again and again keeps every other device from registering,
  with a notice each time; the remedy is to revoke it. A PIN that the user opened
  in the console's settings at the same time may stop being valid.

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

## Appendix B. Result shapes

Normative for 1.0, like the schemas. A member written without a mark is always
present; `?` marks a member that may be absent; `|null` marks a member that is
present and may be null. Servers may add members and clients ignore the ones
they do not know (§9). Paginated results are
`{items: [...], next_cursor?: string|null}`: an absent `next_cursor` and a null
one mean the same, the last page. `cursor` is opaque to clients.

Unpaginated lists are bounded (§1): each item is at most 2 KiB of JSON, and a
server keeps at most 100 jobs (it drops the oldest finished job first), as many
sessions as its connection limit (at most 64), 64 plugins, 32 profiles and 100
notifications (it drops the oldest first).

| Method | Result |
|---|---|
| `auth.pair.begin` | `{pairing_id, expires_in_ms, code_shown_on?: output\|screen}` (`code_shown_on`: draft 1.2, §10.4, §10.7) |
| `auth.pair.complete` | `{device_id, device_secret, granted_scopes[]}` |
| `auth.devices.list` | `{devices: [{device_id, client_name, client_kind, granted_scopes[], paired_at}]}`: the paired devices; revoked ones are not listed |
| `auth.devices.revoke` | `{revoked: device_id}` |
| `system.getCapabilities` | `{capabilities: [Capability]}` |
| `games.getActive` | `{title_id, name, started_at: string\|null}` or `null` |
| `games.getLibrary` | page of `{title_id, name}` |
| `sessions.list` | `{sessions: [Session]}` (at most the connection limit); Session = `{session_id, device_id, client_name, client_kind, started_at, active}` |
| `sessions.getActive` | the caller's own Session |
| `plugins.list` | `{plugins: [{id, name, version, enabled, loaded}]}` (at most 64) |
| `plugins.getInfo` | one plugin object; `plugins.getHealth` → health object as `system.getHealth` |
| `plugins.setEnabled`, `diagnostics.getReport` | Job (§7) |
| `telemetry.getMetrics` | `{metrics: [Metric]}`; Metric = `{id, value: number\|null, unit, ts, quality, source}` (§6; `value` is null when `quality` is `unavailable`) |
| `profiles.list` | `{profiles: [{id, name, description, active}], active_profile: id\|null}` (at most 32 profiles) |
| `profiles.get` | one profile; `profiles.apply` / `profiles.reset` → `{active_profile: id\|null}` |
| `diagnostics.getHealth` | health object; `diagnostics.getLogs` → page of `{ts, level: debug\|info\|warn\|error, message, source}` (`level` filter is a minimum: debug < info < warn < error) |
| `notifications.list` | `{notifications: [{id, ts, level, title, message, acknowledged}]}` (at most 100); `acknowledge` → `{id, acknowledged: true}` |
| `events.subscribe` / `events.unsubscribe` | `{subscribed: [pattern]}`: the connection's patterns after the call (§8) |
| `jobs.get` / `jobs.cancel` | Job (§7); `jobs.list` → `{jobs: [Job]}`, every job the server keeps, at most 100 (not paginated in 1.0) |
| `files.roots` (draft 1.2) | `{roots: [{id, available, writable, free_bytes?}]}` (§10.1) |
| `files.list` (draft 1.2) | page of Entry; Entry = `{name, type: dir\|file\|symlink\|other, size?, mtime?}` (§10.1) |
| `files.stat` (draft 1.2) | one Entry |
| `klog.read` (draft 1.2) | `{items: [{ts, text}], next_cursor: string, lost?, redaction?: "v1"}`: a tail, `next_cursor` always present (§10.2) |
| `console.notify` (draft 1.2) | `{}` (§10.3) |
| `discovery.probe` (draft 1.2) | `{redaction: "v1", items: [{key, status: ok\|missing\|unavailable\|withheld, value?}]}`: every key of §10.5 once, in order |
| `storage.getSpace` (draft 1.2) | `{disk, available, free_bytes?, total_bytes?}`: both numbers when `available`, neither when not (§10.6) |
| `remoteplay.users` (draft 1.2) | `{users: [{user_id, name, account_id?: string\|null, foreground}]}`: `account_id` is base64 of 8 bytes, `null` for a user with no account, absent when the console did not say (§10.8) |
| `remoteplay.register.begin` (draft 1.2) | `{pin, expires_in_s}`: `pin` is a string of 8 digits, `expires_in_s` an integer in 1..300 (§10.8) |
| `remoteplay.register.end` (draft 1.2) | `{registered: true\|false\|null}` (§10.8) |
