# ConsoleProvider — the app-side console interface, version 1

Status: **draft, v1**. This file is the canonical, language-neutral definition
of the ConsoleProvider interface and of NovaProvider, its reference
implementation. NOVA-SDK implements it in C++ (`nova/provider.hpp`,
`nova/nova_provider.hpp`); OrbisLink (C++) and OrbisLinkTV (Kotlin) mirror it
and follow the rules and tables here.

A ConsoleProvider is what an app talks to when it talks to "the console": one
object per software that runs there and answers the app. NOVA is one provider;
an adapter for another payload lives in the app that needs it. The interface
says nothing about any particular payload, and NOVA-SDK contains no code for
one.

The interface is **not** part of the wire protocol. [PROTOCOL.md](PROTOCOL.md)
defines what a NOVA Bridge answers; this file defines how an app sees a
console. A capability listed here does not imply a Bridge method: where NOVA v1
has no method, NovaProvider reports the capability as unsupported. The Bridge
protocol gets new methods only through its own roadmap (PROTOCOL.md §9).

## 1. Members

| Member | Result | Meaning |
|---|---|---|
| `id` | string | Stable lowercase id, e.g. `nova`. |
| `displayName` | string | For the UI, e.g. `NOVA`. |
| `detect()` | bool | `true`: this provider answers at the configured console. Needs no pairing or login. `false` when nothing answers or the answer is not this provider. A provider that answers but is busy (NOVA: HTTP 503) is the error `unreachable`, retryable, not `false`. |
| `version()` | string | The provider's version as it reports it. Needs no pairing. |
| `capabilities()` | map capability → support | Always all ten capabilities (§2). |
| operations | §2 | Grouped by capability. |

C++ spells members in snake_case (`display_name()`, `read_klog()`); Kotlin
in camelCase. The names in this file (`installQueue`, `notSupported`, ...)
are the serialized names and are the same everywhere.

## 2. Capabilities

Ten capabilities, in the maintainer's priority order:

| Name | Meaning | Operations |
|---|---|---|
| `install` | Install a package from an http(s) URL (the server must support Range requests). | `install(request)` |
| `uninstall` | Remove an installed title. | `uninstall(titleId)` |
| `installQueue` | List and cancel install tasks. | `installQueue()`, `cancelInstall(taskId)` |
| `status` | Console status: firmware, provider version, uptime, free space, running title, network. | `status()` |
| `events` | Push events (§5). | `subscribe(kinds, sink)`, `unsubscribe(id)` |
| `restMode` | Put the console into rest mode. | `enterRestMode()` |
| `klog` | The **kernel** log, and only that. A provider's own application log is not klog. | `readKlog(cursor, limit)` |
| `saves` | Browse, read and write save data folders. | `listSaves(titleId)`, `listSaveFiles(save)`, `readSaveFile`, `writeSaveFile` |
| `files` | Browse, read and write files, within whatever paths the provider allows. | `listFiles(path)`, `readFile`, `writeFile` |
| `notify` | Show an on-screen notification on the console. | `notify(message)` |

Support is a tri-state:
- `supported`: the provider implements it.
- `unsupported`: the provider does not implement it.
- `untested`: the provider implements it, but its version is not in the
  app's list of tested versions. Operations then answer `versionUntested`
  unless the app opts in (`allowUntested`).

Support describes the provider, not the current pairing or moment. A
capability the provider implements but this pairing may not use, or that is
busy now, is still `supported`; the operation answers the error in §3.

New capabilities are added only additively, with a version bump of this file.
Apps treat a capability name they do not know as `unsupported`.

## 3. Results and errors

Every operation returns a result: a value or a `ProviderError`. **No
exception crosses the interface**, in any language. A `ProviderError` has:
- `kind`, one of:

| Kind | When | Typical app reaction |
|---|---|---|
| `notSupported` | The capability is `unsupported`, or the requested variant is (e.g. an event kind). | Hide the feature. |
| `versionUntested` | The capability is `untested` and the app did not opt in. | Offer "try anyway". |
| `unreachable` | Nothing answers, the console is busy, the connection dropped, the session ended, or a reconnect (and re-login) is in progress. | Retry later. |
| `authRequired` | Not paired, the stored pairing was refused, or this pairing lacks the permission. | Offer pairing (or pairing with more permissions) as a user action. Never forget the stored pairing on this error alone (PROTOCOL.md §4.4 L2). |
| `providerChanged` | The console's answer is not what this provider object expects: a different provider or protocol major than at the first login, or a malformed or implausible answer. | Drop the provider object and run detection again. |
| `failed` | Everything else; `message` says what. | Show the message. |

- `message`: human-readable detail.
- `code`: the provider's own error code when it gave one (NOVA: the wire
  error name, e.g. `PERMISSION_DENIED`), else empty.
- `retryable`: a later retry may succeed.

Rules for every provider:
1. Never fake a success. An operation whose capability is `unsupported`
   answers `notSupported` **without contacting the console**.
2. Data the provider cannot observe stays empty (unknown), never guessed.
3. Operations may block up to the provider's timeout: call them off UI
   threads. Event sinks run on a provider thread: return quickly, never call
   the provider from a sink.

## 4. Data

| Type | Fields |
|---|---|
| `TitleRef` | `titleId`, `name` (may be empty) |
| `ConsoleStatus` | `firmware?`, `providerVersion` (as `version()`), `uptimeMs?` (the console's), `freeSpaceBytes?`, `runningTitleKnown` (false: the provider cannot tell), `runningTitle?` (empty and known: nothing runs), `network?` (`wired` \| `wifi`) |
| `LogLine` / `LogPage` | `ts` (ISO-8601 UTC, may be empty), `text` / `lines`, `nextCursor?` |
| `InstallRequest` | `url`, `titleId?`, `name?` |
| `InstallTask` | `id`, `titleId`, `name`, `state` (`queued` \| `downloading` \| `installing` \| `completed` \| `failed` \| `cancelled`), `progress?` (0..1), `bytesDone`, `bytesTotal?`, `error` |
| `SaveRef` | `user` (an opaque local handle chosen by the provider, never an account id), `titleId`, `dirName` |
| `SaveFolder` / `FileEntry` | `ref`, `sizeBytes?`, `modifiedAt` / `path`, `directory`, `sizeBytes?`, `modifiedAt` |
| `ProviderEvent` | `kind`, `name` (the provider's own event name), `title?`, `install?`, `powerState` (`rest` \| `on`), `streamable?`, `payload` (the provider's payload as JSON text) |

## 5. Events

`subscribe(kinds, sink)` with kinds from: `titleChanged` (the foreground
title changed; `title` empty = none), `installProgress`, `powerChanged`,
`streamableChanged` (whether the current screen can be streamed by Remote
Play), `other` (every event of the provider, raw). A kind the provider cannot
deliver answers `notSupported`; nothing is subscribed then.

## 6. NovaProvider

NovaProvider wraps the NOVA client. Its options: the Bridge endpoint
(`ws://127.0.0.1:7710/nova/v1` by default), the device credentials from NOVA
pairing (optional), a timeout, the list of tested Bridge versions (hello
`bridge_version`; empty = no list) and `allowUntested`.

### 6.1 Capability table

| Capability | NOVA Bridge capability | Operations |
|---|---|---|
| `status` | `system.status` | `status()` |
| `events` | `events` | `subscribe`, `unsubscribe` |
| `install`, `uninstall`, `installQueue`, `restMode`, `klog`, `saves`, `files`, `notify` | none | always `unsupported` |

The eight have no NOVA v1 method (PROTOCOL.md §6). In particular
`diagnostics.getLogs` is NOVA's own redacted log, not `klog`, and the
`notifications.*` methods are the Runtime's own inbox, not `notify`; both stay
reachable through the NOVA client, outside this interface.

### 6.2 From the manifest to the tri-state

`capabilities()` logs in (it needs pairing) and reads the capability manifest
received at login (PROTOCOL.md §5). For each mapped capability, with `c` the
NOVA capability from the table:
1. `c` absent from the manifest, or `supported: false` → `unsupported`.
2. `supported: true` and a tested-versions list is set that does not contain
   the hello `bridge_version` → `untested`.
3. `supported: true` otherwise → `supported`.

`available` and `granted` do not change the tri-state. Unmapped capabilities
are always `unsupported`.

### 6.3 Checks at call time

An operation of a mapped capability runs these checks in order and stops at
the first that fails; only the last step and the identity check (§6.5) send
requests:
1. No device credentials → `authRequired`.
2. Not connected: connect and log in; failures map by §6.4. A reconnect in
   progress → `unreachable` (code `TRANSPORT_ERROR`, retryable).
3. First login, or a login since the last check: identity check (§6.5).
4. Tri-state `unsupported` → `notSupported`.
5. Tri-state `untested` and `allowUntested` off → `versionUntested`.
6. `granted: false` → `authRequired`, code `PERMISSION_DENIED`, not
   retryable (this pairing lacks the scope: pair again with it).
7. Send the request. `available: false` is not checked locally (the manifest
   is a snapshot); the Bridge answers `CAPABILITY_UNAVAILABLE` →
   `failed`, retryable.

`detect()` and `version()` use an anonymous connection and need no
credentials. `detect()` is `true` when the hello lists a `1.x` protocol
version, `false` when nothing answers or the hello does not. An HTTP 503 on
the upgrade (the Bridge is full, PROTOCOL.md §1) is `unreachable`, code
`HTTP_503`, retryable, for both.

### 6.4 Wire error → error kind

| NOVA error code | Kind |
|---|---|
| `METHOD_NOT_FOUND`, `CAPABILITY_UNSUPPORTED` | `notSupported` |
| `UNAUTHENTICATED`, `PERMISSION_DENIED` | `authRequired` |
| `SESSION_EXPIRED` | `unreachable`, retryable: the client logs in again by itself (PROTOCOL.md §4.3) |
| transport failure, cancelled | `unreachable` |
| malformed answer (client `PROTOCOL_ERROR`), `UNSUPPORTED_VERSION`, `REPLAY_DETECTED` | `providerChanged` |
| every other code, including `CAPABILITY_UNAVAILABLE`, `RATE_LIMITED`, `DEADLINE_EXCEEDED` | `failed` |

`code` carries the wire name; `retryable` is the response's flag (except
`SESSION_EXPIRED`, above). A response
NovaProvider cannot parse (missing or mistyped fields) is `providerChanged`.

### 6.5 Identity (`providerChanged`)

After every login (the first one and each automatic re-login after a
reconnect), before the next operation proceeds, NovaProvider reads:
- the hello `provider`, and
- when `system.info` is usable for this pairing: `system.getInfo`
  `provider.id` and the major of its `protocol_version`.

The first login records these values. After a later login, a value that
differs from the recorded one (each compared only when both are known) is a
change: the operation answers `providerChanged`, the connection is closed, no
further events reach the sinks, and every later operation of that object
answers `providerChanged` too. The app then drops the object and runs
detection again; a new object records the new identity. If the identity
cannot be read (e.g. a transport failure), the operation answers that error
and the check runs again on the next call.

### 6.6 Operations

- `status()`: calls `system.getStatus` (its fields describe the Bridge, not
  the console, so none is copied: `uptimeMs` stays empty). `providerVersion`
  is the hello `bridge_version`. Best effort, each left empty when not usable
  or failing: `firmware` from `system.getInfo`; `runningTitle` from
  `games.getActive` (`runningTitleKnown` true once it answered). `freeSpaceBytes`
  and `network` stay empty (no NOVA v1 method).
- `subscribe`: `other` subscribes to `*` and passes every event; `titleChanged`
  needs `events.game.started` and `events.game.exited` supported in the
  manifest and maps `game.started {title_id, name?}` to a title and
  `game.exited` to none. Other kinds → `notSupported`.
- All other operations → `notSupported`.

## 7. Conformance

`nova-conformance` runs NovaProvider against the Bridge under test
(`provider.*` checks): detection, version, the tri-state against the
manifest (§6.2), the call-time errors (§6.3), the unsupported operations and
the no-pairing case. NovaProvider's own tests (`tests/test_integration.cpp`)
also cover `untested`, `unreachable` and `providerChanged`.
