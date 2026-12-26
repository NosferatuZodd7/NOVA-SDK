# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.1] - Unreleased

The contract text changed (PROTOCOL.md), hence the version bump.

### Added
- `bridge_release`, optional, in the hello and in `system.getInfo` (PROTOCOL.md §4.3): the full version of the build that
  runs (`0.1.0-dev.3`), or `X.Y.Z-local` for a build that is not a release. It only informs; `bridge_version` is as it
  was. The NOVA Runtime's v0.1.0-dev.1 and v0.1.0-dev.2 do not send it. Client: `ServerHello::bridge_release` and
  `SystemInfo::bridge_release`, empty when absent, not a string or over 32 bytes. Mock Bridge: sent when `system.json`
  has it. Conformance: accepted absent, its form checked when present. The C ABI is unchanged.

### Changed
- Draft 1.2 files (PROTOCOL.md §10.1): what a client sees when a drive stops answering: `CAPABILITY_UNAVAILABLE` in
  about 2 s, only for that root; `available: false` only once the provider's own check gets no answer either; and
  `files.roots_changed` at most once per root and check. The check goes ahead of the requests that wait, so a drive that
  is only busy stays available. No code changed.
- PROTOCOL.md §7: a cancelled job that has not stopped yet when the provider crashes runs again after a restart, or is
  `failed`.

### Fixed
- nova-conformance: `jobs.cancel` failed now and then on a busy machine, when the Bridge answered `running` because the
  job was still stopping. That answer is accepted if the job then ends as `cancelled` within the job timeout
  (`--job-timeout-ms`, 30 s); a job that ends in any other way, or not in time, still fails. PROTOCOL.md §7 now says
  what `jobs.cancel` answers and what a client has to wait for. The mock Bridge does the same as the NOVA Runtime: a
  job starts at once, and cancelling one that runs answers `running`, with `job.cancelled` at its next step.
- nova-conformance: `limits.connections` (`--limits`) failed now and then on a busy machine that still counted a
  connection the tool had just closed. With fewer than 8 accepted it now asks twice more, a second apart; a Bridge
  whose limit is below 8 still fails. The result says which try it was (`(at try 2)`) when it was not the first.
- Client: the limit of a request is a total, from the call to its answer. Over TCP a server could stretch it for ever
  with pings, fragments of a message that never ends, or by not reading (a send, a pong or the close frame then
  blocked, and `disconnect()` with it). Now nothing received prolongs it and no send waits for the peer: what the
  socket does not take is kept (at most 16 MiB, then a send fails) and sent as the peer reads; a peer that does not
  read gets the answer to its latest ping only. `disconnect()`, `~Client()` and `ITransport::close()` also end a
  connect, a handshake and a reconnect in progress, within about 100 ms; a `connect()` that a `disconnect()` catches
  at its very end fails too, instead of leaving a client whose requests never end. `connect_timeout` covers all the
  addresses of a host name together (resolving the name itself is not under it). `ITransport` keeps its interface; its
  contract in `transport.hpp` now says all this for transports of your own. New ctest `client.limits`, with hostile
  servers.
- Client: `Retry-After` of an HTTP 503 is limited to 300 s; a huge value overflowed `details.retry_after_ms`.
- nova-conformance skips a capability whose `permission_required` is a scope it does not know (PROTOCOL.md §9), in
  `system.getCapabilities` and in the login's manifest, instead of calling it malformed: an older tool goes on
  working with a newer Bridge. The rule is now `nova::protocol::needs_unknown_scope`, used by the client too; the
  mock's `--with-unavailable-sample` adds such a capability (`future.sample`, a made-up scope).
- `nova::protocol::redact_evidence` no longer uses `std::regex`: MSVC's engine gave up on 1024-code-point inputs
  (`error_complexity`), and a backtracking engine is a time and stack risk on a console. Each of the eight
  patterns of redaction v1 is now a hand-written scanner, linear in the input, with exactly the regex result;
  `redact-v1.json` keeps its 29 cases and adds 9 adversarial ones (8 of 1024 code points, one of 64 KiB that is
  withheld), and a test bounds their run time.

### Added (protocol v2 draft, for independent review, no runtime yet)
- `docs/PROTOCOL_V2_DRAFT.md`: channel encryption for a next major version. X25519 + HKDF-SHA256 + ChaCha20-Poly1305;
  pairing with a one-time 60-bit code (12 symbols) that proves the user's approval and cannot be searched offline
  from a recording, login with ephemeral keys mixed with `device_secret` (forward secrecy, mutual proofs), and
  encrypted, ordered records for every message after login (fixes L1 and L2 of v1; L3 to L6 unchanged). Open
  questions listed for reviewers (PAKE with 6 digits instead, sealed scopes, secrets at rest, downgrade, rekeying).
  No SDK, mock or runtime code implements it. Test vectors `protocol/testvectors/v2-draft.json` from the
  standard-library reference `gen_v2_draft.py`; `--check` (ctest `protocol.testvectors_v2`, CI) checks the
  RFC 7748, 8439 and 5869 vectors, that the file is bit-exact, and every X25519, HKDF and AEAD result against the
  `cryptography` package when it is installed.

### Added (draft 1.2, not released, needs hardware test)
- Remote Play registration without typing (PROTOCOL.md §10.8): `remoteplay.users` (the users signed in now, each with
  its account id as a Remote Play client sends it, or `null` when the user has no account),
  `remoteplay.register.begin` (the console's 8-digit registration PIN) and `remoteplay.register.end` (whether a
  device was registered). New **privileged** scope `PAIR_REMOTE_PLAY` (bit 14), in no default, and capabilities
  `remoteplay.users` and `remoteplay.register`. One PIN at a time, of one device and one session (`CONFLICT` for
  another device), at most 300 s, 3 per device and 6 per console in 60 s, and a notice on the console each time. PIN
  and account ids go to the caller only. NOVA-SDK: `nova::protocol::encode_account_id`, `is_valid_account_id`,
  `is_valid_remoteplay_pin`, `kMaxRegisterSeconds`, `kMaxRegistersPerDevice`, `kMaxRegistersPerConsole`,
  `kRegisterWindowMs`; client `remoteplay()` with `users`, `register_begin` and `register_end`. Mock Bridge:
  `fixtures/remoteplay.json`, `MockBridge::set_remoteplay`, `MockBridgeConfig::register_ttl`; `--approve-privileged`
  and `--screen-approval` also grant the scope. nova-conformance: `remoteplay.*`; its draft device also requests the
  scope, and on a console it makes real PINs (given up at once) and shows their notices. Schemas updated; the C ABI is
  unchanged.
- Pairing with a provider whose output nobody reads any more (PROTOCOL.md §10.7): the code is on the console's screen
  only, `code_shown_on: "screen"`, so a second app can pair with a NOVA that is already running. It approves nothing:
  privileged scopes still need §10.4. At most 3 codes on the screen per address and 6 per console in any 60 s
  (`RATE_LIMITED` with `retry_after_ms`; `nova::protocol::kMaxScreenCodesPerAddress`, `kMaxScreenCodesPerConsole`,
  `kScreenCodeWindowMs`), approvals by code included. No client change: a 1.0 client pairs with the code read from the
  screen. Mock Bridge: `--output-closed` (`MockBridgeConfig::output_closed`), the same limit, and
  `CAPABILITY_UNAVAILABLE` when a code must go to the screen and `on_screen_code` is not set. nova-conformance waits
  out the limit once per pairing, and `approval.screen_grants` is a Skip, not a failure, when the scope is not granted:
  the code may be on the screen because the output is closed. New ctest `conformance.mock_output_closed`.
- `storage.getSpace {disk}` (PROTOCOL.md §10.6): free and total bytes of one disk, by a name from a fixed list
  (`internal`, `external`, `usb0`..`usb7`), never a path. Capability `storage.space`, scope `READ_TELEMETRY` (a
  default, so no new pairing). An absent disk is `available: false` with no number; `internal` is never absent
  (`CAPABILITY_UNAVAILABLE`; an `available: false` for it is `PROTOCOL_ERROR`). A drive that does not answer costs its
  own requests 2 s and delays no other disk. NOVA-SDK: `nova::protocol::kDiskNames`, `is_valid_disk_name`; client
  `storage().get_space(disk)` → `DiskSpace` (another name is not sent; an answer for another disk, or with impossible
  numbers, is `PROTOCOL_ERROR`). Mock Bridge: `fixtures/disks.json`, `MockBridge::set_disks`. Conformance:
  `space.unsupported` or `space.needs_login`, `space.params`, `space.disks`. Schemas updated.
- `console.notify` is stricter (PROTOCOL.md §10.3). At most 3 notices per device **and 6 for the whole console** in
  any **60 s** (was 3 per device in 30 s), counted by the provider and not reset by a new connection or pairing. A
  text that looks private is `INVALID_REQUEST`: redaction v1 (§10.5) would change it, or it has a run of exactly six
  digits. A `client_name` that looks private in the same way, or has nothing displayable, is left out and the notice is
  shown as `NOVA: <text>`; it is never refused for its name. A console call that fails or does not return is
  `BACKEND_ERROR`. `nova::protocol::notice_text` has the text rule (`notice-v1.json` has 28 more cases,
  `verify_notice.py` recomputes them) and `kMaxNoticesPerDevice`, `kMaxNoticesPerConsole` and `kNoticeWindowMs` the
  limits; the mock Bridge follows both. nova-conformance: new `notify.private` (Skip on a Bridge from before the
  rule), and `notify.send` is a Skip, not a failure, when the console's minute is already used up.
- `klog.read` lines may be redacted (PROTOCOL.md §10.2): a provider that sends `redaction: "v1"` runs each line
  through redaction v1 (§10.5) before it keeps it, a line over 1024 code points becomes `<withheld>`, and it keeps
  at most 2000 lines, answers under 256 KiB and reconnects to the activator's service at most every 5 s.
  `READ_KERNEL_LOG` stays privileged (the content is system-wide; the rule is a floor). NOVA-SDK:
  `nova::protocol::redact_log_line`. Mock Bridge: lines redacted on load, one fixture line with a simulated
  address, MAC and account. Conformance: `klog.redaction` (every line unchanged by the rule again; Skip for a
  provider without `redaction`).
- `discovery.probe {}` (PROTOCOL.md §10.5): a read-only snapshot of a fixed list of 14 keys (firmware, nine
  sysctl values, CPU and SoC temperature, whether a title runs and its id, never its name), for evidence per
  console and firmware. New opt-in scope `READ_DISCOVERY` (bit 13), capability `discovery.probe`, at most one
  probe per device in 10 s. String values pass redaction `v1` on the provider before they leave: display-safe,
  then accounts (`user@host`), MAC, IPv4, IPv6, absolute paths, long hex runs and serial-like words replaced by
  tags, cut to 256 code points; over 1024 code points or invalid UTF-8 is `withheld`. NOVA-SDK:
  `nova::protocol::redact_evidence`, `is_valid_title_id`, `kDiscoveryKeys`; `protocol/testvectors/redact-v1.json`
  (29 cases) with `verify_redact.py` (ctest `protocol.testvectors_redact`). Mock Bridge: `fixtures/discovery.json`
  (simulated raw values, redacted by the mock). Conformance: `discovery.check_order`, `discovery.granted`,
  `discovery.probe` (every key once, in order, typed, strings unchanged by the rule again, `title.id` pattern),
  `discovery.rate_limit` (with `--limits`); the draft device also requests `READ_DISCOVERY`. Schemas updated.
- `console.notify {text}` (PROTOCOL.md §10.3): a plain on-screen notice for an
  app's own events, capability `console.notify`, new opt-in scope
  `NOTIFY_CONSOLE` (bit 12; in no default, granted only when named, no
  approval). The console shows `NOVA (<client_name>): <text>` with both parts
  display-safe; `text` is 1..120 code points; at most 3 notices per device in
  30 s (`RATE_LIMITED` with `retry_after_ms`). `nova::protocol::notice_text`,
  test vectors `protocol/testvectors/notice-v1.json` with an independent
  Python check (`verify_notice.py`, ctest `protocol.testvectors_notice`),
  params schema, mock Bridge handler (prints `SIMULATED SCREEN: ...`) and
  fixture capability. NovaProvider still maps `notify` to unsupported.
- Approval by an on-screen code (PROTOCOL.md §10.4): when a pairing requests a
  privileged scope, a provider with a screen shows the code there only, says
  so with the optional `auth.pair.begin` member `code_shown_on: "screen"`,
  and a correct proof approves the privileged scopes requested. Client:
  `PairingTicket::code_shown_on`. Mock Bridge: `--screen-approval`
  (`MockBridgeConfig::screen_approval`, `on_screen_code`).
- nova-conformance: the draft device also requests `NOTIFY_CONSOLE`; new
  checks `notify.check_order`, `notify.granted`, `notify.params`,
  `notify.send` (shows one notice on a console), `notify.rate_limit` (with
  `--limits`), `approval.code_shown_on`, `approval.screen_grants`. New ctest
  `conformance.mock_screen_approval`. Host and mock only: **build verified
  and host tests only**.
- Draft 1.2 `files.roots_changed` (PROTOCOL.md §8, §10.1) also covers free
  space: it is published when an available root's `free_bytes` appears,
  disappears or moves by at least 64 MiB since the last event, at most once
  per provider check; `free_bytes` is given only for an available root.
  nova-conformance `files.roots` checks that.

### Added (Windows)
- Client TCP transport on Windows (Winsock 2, system library `ws2_32`): the
  POSIX code path with the Winsock calls swapped in (non-blocking connect
  bounded by the caller's timeout, `TCP_NODELAY`, sockets not inherited by
  child processes). Error texts come from the system. Protocol and wire format
  unchanged. One known difference: Windows retries a refused connection for
  about two seconds, so a refused connect with a shorter timeout reports
  "connect timed out" where Linux reports the refusal at once.
- Default random source on Windows: `BCryptGenRandom` with
  `BCRYPT_USE_SYSTEM_PREFERRED_RNG` (system library `bcrypt`). Only the source
  of random bytes changed, not the algorithms nor the protocol. It fails
  closed: any error status, or a length one call cannot fill, gives "random
  source failed"; there is no fallback.
- CI: Windows jobs with MSVC and MinGW-w64 (MSYS2) build the SDK and run every
  test, including the TCP integration tests and nova-conformance against the
  mock Bridge (the JSON Schema contract check runs in the MSVC job only; MSYS2
  has no jsonschema package, so the MinGW job reports it skipped).

### Changed (TCP transport, every platform)
- A behaviour change beyond the Windows port: `WebSocketTransport::receive()`
  now waits in slices of at most 100 ms and checks for a close between them,
  so `close()` from another thread ends a pending `receive()` within about
  100 ms on Linux, macOS and Windows alike, instead of relying on `shutdown()`
  to wake the wait (not confirmed on Windows). Timeouts and results are
  otherwise unchanged; an idle `receive()` now wakes up to ten times a
  second. New test `close_unblocks_a_pending_receive`.
- Mock Bridge (every platform): after sending a close frame it shuts down only
  its send side and reads and drops what the peer still sends, for at most
  2 s, before closing. Shutting down both sides while the peer was still
  sending (for example the rest of an oversized frame) made Windows reset the
  connection, and the peer lost the 1009 close frame (seen in the MinGW CI
  job). New internal helper `shutdown_send()`. It now also does so after an
  HTTP error (400, 403, 404, 503), and the drain stops after 1 MiB as well as
  2 s, like the NOVA Runtime bridge.

### Not done
- Next improvement: on Windows, protect the stored NOVA credentials with DPAPI
  (PROTOCOL.md §4.5 secure storage; the SDK leaves storage to the host).

### Changed
- License: NOVA-SDK is now **Apache-2.0** (it was MIT), the maintainer's
  decision for the explicit patent grant, made while the contributors are few.
  New `NOTICE` file; every SDK source's SPDX identifier changed. Bundled
  nlohmann/json keeps its own MIT license.
- REGISTRATION_TRANSFER.md (maintainer decisions, no wire change): the
  transfer stays experimental until it has run on a real TV and console and an
  independent review has no open points; the TV MAY keep `account.name` as the
  account's label, only in its encrypted store and never in logs.

### Added (contract, draft 1.2: not released, needs hardware test)
- Protocol v1.0 is still not frozen; this is an additive **draft** minor
  (PROTOCOL.md §10). The wire `version` stays `"1.0"`; pairing (§4.2) is
  unchanged.
- Scopes `READ_FILES` (opt-in: in no default, granted to either kind only when
  named, no approval) and `READ_KERNEL_LOG` (privileged like `ADMIN_OPERATIONS`:
  a provider with no way to ask never grants it). New C++ helper
  `opt_in_scopes()`; `privileged_scopes()` includes `READ_KERNEL_LOG`.
- Methods `files.roots`, `files.list {root, path?, cursor?, limit≤200}`,
  `files.stat {root, path?}` (capability `files.read`: metadata of
  provider-chosen roots, read-only, never follows a symbolic link, no file
  bytes) and `klog.read {cursor?, limit?}` (capability `klog.read`: a relay of
  the activator's klog service with a bounded buffer; a tail whose
  `next_cursor` is always present, `lost` counts dropped lines). Event
  `files.roots_changed`. Schemas (`params`, `capability-manifest`) and
  Appendix B rows. `nova::protocol::is_valid_files_path`.
- Mock Bridge: fixtures `files.json` (a simulated tree with an unavailable root
  and a symbolic link) and `klog.json`; `--approve-privileged` also grants
  `READ_KERNEL_LOG`.
- nova-conformance: check groups `files.*` (check order, opt-in grant, roots,
  unknown and unavailable roots, params, path escapes, listing, paging, stat,
  symbolic links never followed) and `klog.*` (check order, read or a typed
  `CAPABILITY_UNAVAILABLE`, params, paging). They pair a second device that
  asks for both scopes; `--code-file` waits for its new code, `--code-stdin`
  asks twice, and `--revoke-self` revokes it too.
- Not changed: NovaProvider still reports `files` and `klog` as unsupported
  (PROVIDER.md §6.1); it maps them only after a hardware test.

### Changed (contract, v1 freeze candidate)
- §4.2: a session may revoke its **own** device with `auth.devices.revoke`
  without `ADMIN_OPERATIONS` (another device still needs it), so "unpair"
  works on providers that never grant that scope. Same method and result.
- §4.2: the pairing code appears on the provider's **local output channel**
  (for the NOVA Runtime v1, the payload's own output such as the loader's
  terminal), not necessarily on the TV screen; clients must not promise an
  on-screen code.
- §3.1 (new): the order in which a server checks a request.
  `CAPABILITY_UNSUPPORTED` comes before `PERMISSION_DENIED`; the limits
  (`RATE_LIMITED`) come before decoding.
- §2: envelope rules made explicit: `id` characters, absent `params` = `{}`,
  `deadline_ms` range, pre-login `seq`/`mac` ignored, unknown members
  ignored, repeated member names (last wins). §1: binary frames close with
  1003, invalid UTF-8 with 1007. §4.3: a second `auth.login` on a connection
  is `CONFLICT`.
- §4.1 and §9: forward compatibility. Unknown scope names in
  `requested_scopes` are ignored (were `INVALID_REQUEST` in the mock);
  clients ignore unknown names in `granted_scopes` and skip a capability whose
  `permission_required` they do not know; unknown error codes follow
  `retryable`. The schemas describe what a 1.0 sender emits.
- §8: event payloads defined; at most 64 subscription patterns per
  connection, and a subscribe over that changes nothing.
- §4.4: limitation L2 (responses and events carry no MAC). §4.5 (new):
  security requirements: randomness fails closed, `127.0.0.1` by default,
  minimal scopes, secret handling.
- Client: when the secure random source fails, `connect()` with credentials,
  `login()` and `pair_begin()` fail with `INTERNAL` and send nothing (they
  threw before). `pair_complete()` ignores unknown granted scope names; login
  skips capabilities that need an unknown scope.
- Mock Bridge follows all of the above. `nova-conformance --revoke-self` no
  longer asks for `ADMIN_OPERATIONS`; new checks
  `pairing.unknown_scope_ignored`, `auth.revoke_other_denied`,
  `events.subscription_limit`.

### Changed (contract, v1 freeze candidate 2: freeze review)
- §4.3: at session expiry the server sends an unsolicited `SESSION_EXPIRED`
  with `"id":null`, publishes `session.ended` and closes (1008 `expired`); it
  no longer waits for the next message. A client sends nothing between
  `auth.login` and its response; servers handle requests in order. The first
  signed `seq` may be any value of at least 1.
- §4.2: the local output channel is readable only with local access (never
  klog or a network log service). `client_name` is cleaned of control and
  bidi characters before display or logging. A second `auth.pair.begin` gets
  `CONFLICT` with `details.retry_after_ms`; closing the connection that began
  a pairing cancels it. `auth.devices` is supported and available on every
  server. Revoked devices' connections get an id-null `UNAUTHENTICATED`, then
  a 1008 `revoked` close.
- §1: at least 8 connections, then HTTP 503 with `Retry-After`; 30 s
  pre-login idle timeout; an upgrade with an `Origin` header gets HTTP 403;
  close codes 1008 (`replay`, `revoked`, `expired`, `idle`) and 1001 on
  shutdown; the 256 KiB and depth-32 limits apply to server messages too.
- §2: string lengths count Unicode code points; integers have no fraction or
  exponent; pre-login `seq`/`mac` must be well-formed if present (values not
  checked); a server message is an event iff `type` is `"event"`. Fixed the
  error and event examples. §3: `retryable` always equals the table and means
  "a later call may succeed".
- §3.1: step 2 is the per-connection limits only; the order of the auth
  methods' errors is fixed (no randomness, failed-auth limit, params, then
  `CONFLICT`/`NOT_FOUND`/`UNAUTHENTICATED`); `RATE_LIMITED` carries the
  request id when it can be read.
- §4.1: the kind's default set caps the non-privileged scopes. §4.3: the
  remote address is the IP address (IPv6: /64). §4.5: the hello carries a
  placeholder `server_nonce` when randomness fails; "secure storage" defined.
  §7: job state is global, `result` and `jobs.cancel` need the starting
  method's scope.
- §4.4: L2 covers responses (never delete credentials on an error alone); new
  L3 (the NOVA Runtime's pairing code on the loader stream), L4 (revoking one
  other device may be impossible), L5 (device secrets at rest).
- Appendix B is normative; an absent `next_cursor` equals null.
  `request.schema.json` drops `dependentRequired`.
- §3: `details.retry_after_ms` may accompany a non-retryable error (when a
  user-started attempt can succeed); clients never retry those on their own.
- Client: calls made during `login()` are held and sent after its response
  (if `login()` times out, the connection closes and they fail with
  `TRANSPORT_ERROR` instead);
  an id-null `UNAUTHENTICATED` stops reconnecting; a 503's `Retry-After` sets
  the reconnect delay; events are recognised by `type == "event"`.
  NovaProvider maps `SESSION_EXPIRED` to `unreachable` (retryable) and a 503 to
  `unreachable`. New `nova::protocol::utf8_length` and `display_safe`.
- Mock Bridge and `nova-conformance` follow all of the above (new mock
  options `max_connections`, `prelogin_timeout`, `--session-ttl-ms`,
  `--max-connections`; new checks `transport.origin_refused`,
  `pairing.client_name_code_points`, `pairing.close_cancels`,
  `login.check_order`, `login.pipelined_signed`, `session.expiry`,
  `limits.connections`, `auth.revoke_notice`).
- Second review: §1 the `idle` close of a connection that never logged in has
  no preceding error (the "rely on the error" rule is for sessions); the
  connection limit is 8..64; only the lists Appendix B marks as pages are
  paginated, and Appendix B bounds the others (100 jobs, sessions up to the
  connection limit, 64 plugins, 32 profiles, 100 notifications, items of at
  most 2 KiB). §4.3: requests are started in order and may complete out of
  order, except `auth.login`, which completes before any later request is
  checked. §4.2: a server rejects a `client_name` with control or bidi
  characters or cleans it before storing it, so republished names are clean.
  §4.4: new L6 (pairing and connection slots can be held by a LAN peer).
  §6: `games.getActive` `started_at` is `string|null`.
- Client (second review): a non-integer `retry_after_ms` in a 503 no longer
  aborts the app; it is ignored, and an integer is clamped to 0..300000 ms. A
  held call whose deadline passes before the login answers is never sent. A
  revoked device no longer reconnects from the I/O loop. The server's remote
  address key (IPv4, or IPv6 /64) has a unit test. API.md: a request racing
  the expiry close may fail with `TRANSPORT_ERROR`.
- Mock Bridge (second review): the connection slot is reserved during the
  capacity check (no 101 after the limit is reached); `client_name` is
  cleaned at intake; a pending `auth.login` delays later requests on its
  connection (also with `set_method_delay`); at most 100 jobs are kept;
  `--max-connections` accepts 8..64. New conformance check
  `limits.idle_timeout` (with `--limits`).

### Changed (breaking for the draft protocol)
- MAC canonical form: `mac` is now the last member of the request and the
  receiver takes it from the end of the text, so a `"mac"` nested in params no
  longer matters. `encode()`, `sign_request`, `compute_mac` and `verify_mac`
  follow it; requests signed by NOVA-SDK 0.1.0 (`mac` before `params`) are
  rejected with `REPLAY_DETECTED`. New Appendix A vectors.
- An expired session now answers `SESSION_EXPIRED` (new wire code 16,
  `NOVA_ERR_SESSION_EXPIRED`, not retryable) instead of `UNAUTHENTICATED`, and
  the connection closes (see "freeze candidate 2" above); the C++ client
  reconnects and logs in again.
- `session.reconnecting` removed from the v1 event list.

### Added
- ConsoleProvider (`nova/provider.hpp`, [docs/PROVIDER.md](docs/PROVIDER.md)):
  the app-side, provider-independent console interface: `id`, `displayName`,
  `detect()`, `version()`, `capabilities()` over ten capabilities (install,
  uninstall, installQueue, status, events, restMode, klog, saves, files,
  notify), each supported / unsupported / untested, and typed errors
  (notSupported, versionUntested, unreachable, authRequired, providerChanged,
  failed) instead of exceptions. `NovaProvider` (`nova/nova_provider.hpp`) is
  the reference implementation: status and events from the Bridge manifest,
  the other eight unsupported; it detects a changed provider (hello
  `provider`, `system.getInfo` `provider.id`, protocol major) after each
  re-login. No wire change.
- `nova::Result<T, E>`: the error type is now a parameter (default
  `nova::Error`), so the provider results reuse it.
- `nova-conformance`: `provider.*` checks run NovaProvider against the Bridge
  under test.
- Mock Bridge: `set_provider()` simulates a replaced provider.
- `protocol/testvectors/crypto-v1.json`: machine-readable crypto test vectors
  (pairing proof, login proof, session key, request MAC including a nested
  `"mac"`, member order, UTF-8, and requests a receiver must reject) for
  clients written without NOVA-SDK. `verify.py` recomputes them with Python's
  standard library and checks PROTOCOL.md Appendix A against them (ctest
  `protocol.testvectors`); `nova-conformance` checks its own crypto against
  them on every run (`selftest.crypto_vectors`).
- `protocol/schemas/params.schema.json`: params of every method in §6; the
  contract test validates recorded requests against it and checks that it
  covers exactly the SDK's method table.
- `nova-conformance`: `mac.nested_in_params`, `mac.not_last`, and
  `events.subscribe_result` (subscribe/unsubscribe answer `{subscribed: [...]}`
  with the connection's patterns after the call).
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
- Hardening so a client can be written without NOVA-SDK: HMAC key bytes
  stated with a wrong-key vector; the MAC canonical form; which schemas ship;
  `events.subscribe`/`unsubscribe` params and semantics (per-connection
  patterns, no subscription ids); session expiry; 1009 close vs
  `PAYLOAD_TOO_LARGE`; `deadline_ms` bounds the response, not the side effect
  (`DEADLINE_EXCEEDED` = unknown outcome); `session.*` events defined; new §4.4
  naming the v1 security limitation (offline brute force of a captured pairing,
  no TLS until a later protocol version).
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
