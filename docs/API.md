# NOVA-SDK API guide

Wire format: [PROTOCOL.md](PROTOCOL.md). This page covers the C++ client
(`nova::client`), the C ABI (`nova_c`), the protocol library
(`nova::protocol`) and the mock Bridge.

## C++ client

Headers: `nova/client.hpp` (includes `nova/result.hpp`, `nova/types.hpp`,
`nova/transport.hpp`).

### Results and errors

Every operation returns `nova::Result<T>` (usually inside a
`std::future<Result<T>>`, aliased `nova::Future<T>`):

```cpp
auto r = client.games().get_library({std::nullopt, 50}).get();
if (!r) {
    nova::Error e = r.error();          // code, message, retryable, details (JSON)
    if (e.code == nova::ErrorCode::PermissionDenied) { /* ... */ }
}
for (const auto& g : r->items) { /* ... */ }
```

`value()` on an error throws `nova::BadResultAccess`. Error codes 1..16 are the
wire codes of PROTOCOL.md §3. `DeadlineExceeded` means the outcome is unknown:
the request may have taken effect (PROTOCOL.md §2), so re-query before retrying
a call that is not idempotent. SDK-local codes: `TransportError` (connect
failed / connection lost / not connected), `Cancelled` (client disconnected
with the request pending), `ProtocolError` (malformed server message),
`Unknown` (a wire code newer than this SDK).

### Connecting

```cpp
nova::ConnectionOptions o;
o.endpoint = {"192.0.2.10", 7710, "/nova/v1"};
o.credentials = nova::DeviceCredentials{device_id, device_secret};  // optional
o.client_kind = nova::ClientKind::Tv;
o.connect_timeout = 5s;
o.request_timeout = 10s;          // default deadline per request
o.reconnect.max_attempts = 0;     // 0 = keep trying until disconnect()
nova::Client client;
nova::Result<void> r = client.connect(o);   // blocking: open, hello, login
```

`connect()` with credentials logs in and returns once the session is
authenticated; the negotiated capability manifest and scopes are then
available synchronously via `capabilities()`, `capability(id)` and
`granted_scopes()`. Without credentials the connection is anonymous: only
pairing, login and the reduced `system.getInfo` work.

`state()` / `on_state_change()` report `Disconnected`, `Connecting`,
`Connected` (anonymous), `Authenticated`, `Reconnecting`.

### Pairing

```cpp
auto ticket = client.pair_begin("Living room TV", nova::ClientKind::Tv).get();
// the provider shows a 6-digit code: on its local output channel (PROTOCOL.md 4.2), or on the console's screen
// when ticket->code_shown_on == "screen" (draft 1.2, 10.4 and 10.7): tell the user to look there
auto paired = client.pair_complete(*ticket, code_from_user).get();
// store paired->credentials in secure storage (PROTOCOL.md 4.5)
auto login = client.login(paired->credentials).get();
```

Calls made while `login()` is pending are held and sent after its response,
signed if the login succeeded (PROTOCOL.md 4.3). If `login()` times out
(`DEADLINE_EXCEEDED`, outcome unknown), the client closes the connection instead
of sending the held calls unsigned; they fail with `TRANSPORT_ERROR`
(retryable; `unreachable` in ConsoleProvider terms).

`pair_begin` requests the kind's default scopes unless a `ScopeSet` is passed.
`MANAGE_PLUGINS` and `ADMIN_OPERATIONS` (and, draft 1.2, `READ_KERNEL_LOG` and `PAIR_REMOTE_PLAY`) are only granted if approved through
the provider (some never grant them; draft 1.2: a provider may offer the approval by a code on the console's screen,
PROTOCOL.md §10.4). `PairingTicket::code_shown_on == "screen"` alone is no approval: a provider also shows the code
there when nobody reads its output any more (§10.7). Draft 1.2 `READ_FILES`, `NOTIFY_CONSOLE` and `READ_DISCOVERY` only if the set names them; check `paired->granted_scopes`. The Bridge only accepts `pair_complete` on the
connection that ran `pair_begin`: if the client reconnects in between, the
pairing answers `NOT_FOUND` and has to be started again (closing that
connection cancels the pairing). While another pairing is pending,
`pair_begin` fails with `CONFLICT` (not retryable) and `details.retry_after_ms`;
the client never retries it on its own, so offer the user a new attempt after
that time. Draft 1.2: `pair_begin` also fails with `RATE_LIMITED` and
`details.retry_after_ms` when too many codes were on the screen in the last minute
(at most 3 per address and 6 per console), and with `CAPABILITY_UNAVAILABLE` when
nothing can show a code. Do not repeat either without the user: each attempt puts
a message on the TV. An anonymous connection is closed after 30 s, so connect
again for a later attempt.
`client_name` (1..64 code points) is shown with the code; names
received from the Bridge (`devices().list()`, `sessions()`, `device.connected`)
are untrusted text: pass them through `nova::protocol::display_safe` before
you display or log them (PROTOCOL.md 4.2).

### Domain APIs

| Accessor | Methods |
|---|---|
| `system()` | `get_info`, `get_status`, `get_capabilities`, `get_health` |
| `games()` | `get_active` (`optional<Game>`), `get_library(PageRequest)` |
| `sessions()` | `list`, `get_active` (the caller's session) |
| `plugins()` | `list`, `get_info(id)`, `get_health(id)`, `set_enabled(id, bool)` → `Job` |
| `telemetry()` | `get_metrics` (each `Metric` has `quality` measured/estimated/unavailable) |
| `storage()` | `get_space(disk)` → `DiskSpace` (draft 1.2, PROTOCOL.md §10.6). `disk` is one of `nova::protocol::kDiskNames`; another name fails with `INVALID_REQUEST` and is not sent. `free_bytes` and `total_bytes` are set only when `available`: show "not available" otherwise, never 0 |
| `remoteplay()` | `users()` → `RemotePlayUser` list, `register_begin()` → `RemotePlayPin`, `register_end()` → `optional<bool>` (draft 1.2, PROTOCOL.md §10.8; scope `PAIR_REMOTE_PLAY`). See below |
| `profiles()` | `list`, `get(id)`, `apply(id)`, `reset()` |
| `diagnostics()` | `get_health`, `get_logs(PageRequest, level)`, `get_report()` → `Job` |
| `notifications()` | `list`, `acknowledge(id)` |
| `jobs()` | `get(id)`, `list`, `cancel(id)`. A job that runs may come back from `cancel` still `Running`: it is over only at `job.cancelled`, or when `get(id)` says `Cancelled` (PROTOCOL.md §7) |
| `devices()` | `list`, `revoke(id)` (need `ADMIN_OPERATIONS`; revoking the session's own device does not) |

Remote Play registration (draft 1.2, needs hardware test): the console's PIN and
account id for the app's own Remote Play client, so that the user types neither.

```cpp
auto users = client.remoteplay().users().get();        // one with an account_id, the foreground one first; no_account: it cannot register
auto pin = client.remoteplay().register_begin().get(); // shows a notice on the TV; do not log pin->pin
// ... run your Remote Play client's registration handshake with both, on this open connection ...
auto done = client.remoteplay().register_end().get();  // only now, or to give up: earlier the console refuses the handshake
```

PIN and account id cross the network unencrypted (§10.8): tell the user before
the first `register_begin`. The PIN ends with the connection, also when the
client reconnects by itself: then begin again, on a user action. `CONFLICT` means
that another device is registering, `RATE_LIMITED` too many starts (both with
`details.retry_after_ms`), and `BACKEND_ERROR` has the console's own code in
`details.console_code`.

Typed calls fail fast with `CAPABILITY_UNSUPPORTED` when the manifest
negotiated at login says the method's capability is not supported. The
generic escape hatch sends any method and returns raw JSON:

```cpp
nova::CallOptions co;
co.timeout = 2s;                     // sent as deadline_ms and enforced locally
co.idempotency_key = "report-42";    // for job-starting methods
auto j = client.call("diagnostics.getReport", nlohmann::json::object(), co).get();
```

The limit is a total, from the call to its answer: nothing the server sends
(pings, events, half messages) prolongs it, and neither does a server that does
not read. The same holds for `connect_timeout` (open, hello and login), except
for resolving a host name.

### Events and jobs

```cpp
auto sub = client.subscribe({"job.*", "system.warning"}, [](const nova::EventMessage& e) {
    if (auto job = e.job()) { /* job->state, job->progress */ }
}).get();
client.unsubscribe(*sub);
```

Events are deduplicated by `event_id`. Subscriptions are restored after a
reconnect; events emitted while disconnected are lost (at-most-once, §2), so
re-read state (e.g. `jobs().get`) after `Authenticated` is reported again.

### Threading rules

- All `Client` methods are thread-safe. `disconnect()` from another thread ends
  a `connect()` in progress; wait for that `connect()` to return before calling
  `connect()` on the same `Client` again.
- Futures are fulfilled and callbacks run on the client's I/O thread. Do not
  block there and never wait on another `nova::Future` inside a callback.
- Objects captured by handlers must outlive the `Client` (or call
  `disconnect()` first).

### Reconnect

After a successful `connect()`, a lost connection fails pending requests with
`TRANSPORT_ERROR`, switches to `Reconnecting` and retries with exponential
backoff (`initial_delay` × `multiplier`ⁿ, capped at `max_delay`, scaled by a
random factor in `[1 - jitter, 1]`). `disconnect()` cancels the wait
immediately. If login is rejected with `UNAUTHENTICATED`, the Bridge reports
the device revoked (an `UNAUTHENTICATED` with `"id":null`), or `max_attempts`
is reached, the client goes to `Disconnected`; it never deletes credentials
(that is the app's decision, on a user action). When the session expires the
Bridge says so (`SESSION_EXPIRED` with `"id":null`) and closes; a request sent
at that moment fails with `SESSION_EXPIRED`, or with `TRANSPORT_ERROR` when it
races the close. The client then reconnects and logs
in the same way. A Bridge that is full answers HTTP 503: the transport error has
`details.http_status` 503 and `details.retry_after_ms`, and the reconnect waits
at least that long (at most 300 s).

### Transports

`ITransport` (`nova/transport.hpp`) is a text-message stream. Built in:
`make_websocket_transport()` (POSIX TCP + RFC 6455) and
`make_inprocess_transport(InProcessServer&)`. Supply your own through
`ConnectionOptions::transport_factory` (it is called again on every reconnect).
Its `send()` and `close()` must not wait for the peer, and `close()` must end a
pending `connect()` or `receive()` (see the header), or limits and
`disconnect()` wait with it.

### ConsoleProvider

`nova/provider.hpp` is the app-side console interface of
[PROVIDER.md](PROVIDER.md); `nova/nova_provider.hpp` implements it over a
Bridge. Every operation returns `nova::provider::Result<T>` (value or
`ProviderError{kind, message, code, retryable}`) and never throws.

```cpp
nova::provider::NovaProviderOptions po;
po.endpoint = {"192.0.2.20", 7710, "/nova/v1"};
po.credentials = creds;                       // from pairing; without: detect()/version() only
nova::provider::NovaProvider p(po);
if (auto d = p.detect(); d && *d) {
    auto caps = p.capabilities();             // all ten, supported | unsupported | untested
    auto st = p.status();
    if (!st) std::cerr << nova::provider::error_text(st.error()) << "\n";  // e.g. authRequired
}
```

## C ABI

Header `nova/nova_c.h`; link `nova::c` (shared, `libnova_c.so.1`) or
`nova::c_static`. The header comment is the reference for ownership, string
lifetime and thread safety. In short:

- Every `char**` output is allocated by the library and freed with
  `nova_string_free()`; input strings are only borrowed during the call.
- `nova_status_t` values 1..15 equal the protocol error codes; on failure the
  error object is returned as JSON in the output string when there is one.
- Callbacks run on the I/O thread: do not call blocking `nova_*` functions from them.
- `nova_connect_options_t.struct_size` must be set (use
  `nova_connect_options_init`). `NOVA_C_ABI_VERSION` / `nova_abi_version()`.

Functions: `nova_client_create/destroy/connect/disconnect/is_authenticated`,
`nova_client_call` (generic), `nova_client_get_system_info`,
`nova_client_get_capabilities`, `nova_client_pair_begin/pair_complete/login`,
`nova_client_subscribe/unsubscribe`, `nova_string_free`, `nova_status_string`,
`nova_sdk_version`.

## Protocol library (server side)

`nova/protocol.hpp` is what a Bridge implementation needs:

```cpp
using namespace nova::protocol;
auto d = decode_request(text);                       // size/depth limits, strict envelope checks
if (!d) send(encode(Response::failure(d.id, d.error)));
if (authenticated && (!d.value->mac || !verify_mac(session_key, text, *d.value->mac) || *d.value->seq <= last_seq))
    /* REPLAY_DETECTED, close */;
const MethodInfo* m = find_method(d.value->method);  // scope, capability, pre-login flag
```

Also: `pairing_proof`, `login_proof`, `derive_session_key`, `compute_mac`,
`sign_request`, `generate_nonce/device_secret/pairing_code`,
`default_scopes(ClientKind)`, `Capability`/`Job` JSON conversion,
`ws::Decoder` / `ws::encode_message` / `ws::parse_upgrade_request` /
`ws::make_upgrade_response`. Random numbers come from `getrandom()` or
`/dev/urandom`; a console port installs its own source with
`set_random_source()`.

## Mock Bridge

```cpp
nova::mock::MockBridgeConfig cfg;
cfg.fixtures_dir = "fixtures";
cfg.pairing_code = "123456";                  // fixed code for tests
nova::mock::MockBridge bridge(cfg);
opts.transport_factory = bridge.transport_factory();   // in-process
// or: auto port = bridge.listen("127.0.0.1", 0);      // real WebSocket server
auto creds = bridge.add_device("test", nova::ClientKind::Desktop, nova::protocol::default_scopes(nova::ClientKind::Desktop));
bridge.emit_event("game.started", {{"title_id", "TEST00002"}});
bridge.set_method_delay("system.getStatus", 500ms);   // deadline tests
bridge.drop_connections();                             // reconnect tests
bridge.set_provider({"other", "Other provider", "1.0"});   // provider swapped (ProviderChanged tests)
```

`cfg.unavailable_sample = true` (CLI: `--with-unavailable-sample`, off by
default) reports `telemetry.metrics` as unsupported and `games.library` as
unavailable, to exercise `CAPABILITY_UNSUPPORTED` / `CAPABILITY_UNAVAILABLE`
handling, and adds `future.sample`, which needs a made-up scope (clients skip
it, PROTOCOL.md §9).

Destroy clients before the bridge they are connected to. Result shapes are
listed in PROTOCOL.md Appendix B. The fixture plugin `sample.broken` makes
`plugins.setEnabled` jobs fail, to exercise `job.failed`.
