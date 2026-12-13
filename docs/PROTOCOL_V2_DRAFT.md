# NOVA Bridge protocol v2: channel encryption (DRAFT)

Status: **draft for independent review. No runtime yet.** No NOVA-SDK client,
no mock bridge and no NOVA Runtime implements anything in this file, and
nothing here is frozen. It exists so that the design can be reviewed before
any code depends on it. v1 ([PROTOCOL.md](PROTOCOL.md)) stays the only
protocol in use.

Test vectors: `protocol/testvectors/v2-draft.json`. Its generator, a
standard-library reference of every computation below, is
`protocol/testvectors/gen_v2_draft.py`. `gen_v2_draft.py --check` (ctest
`protocol.testvectors_v2`) checks the published RFC vectors and checks that the
file is bit-exact. When the `cryptography` package is installed, it also
recomputes every X25519, HKDF and AEAD result with that package as a second
implementation. The reference is not constant-time and must never protect real
traffic.

## 1. Goals

v2 removes the v1 limitations that come from having no cryptographic channel
(PROTOCOL.md §4.4):
- **L1.** A passive observer of a pairing or a session learns nothing: no
  `device_secret` and no request or response contents. Nothing in the pairing
  exchange allows an offline search for the code (§3.4).
- **L2.** Every response and event is authenticated, not only requests. Every
  message is encrypted and in order (§5).
- Each session has forward secrecy: a `device_secret` that leaks later does
  not decrypt sessions recorded earlier.

Not goals, and unchanged from v1:
- **L3**: a code shown on a channel that is not local still lets the reader
  pair. §10.4 (on-screen code) is the fix, not v2.
- **L4**: revocation.
- **L5**: device secrets at rest on the server.
- **L6**: slots held by a LAN peer.
- Methods, scopes, capabilities and result shapes: v2 changes only how
  messages are carried and how pairing and login are done.

## 2. Primitives and conventions

- X25519 (RFC 7748), SHA-256, HMAC-SHA256, HKDF-SHA256 (RFC 5869) and
  ChaCha20-Poly1305 (RFC 8439). Every one of them is in libsodium, BoringSSL,
  OpenSSL, Android, Apple CryptoKit and Windows CNG.
- `lp(x)` = the 4-byte big-endian length of `x`, then `x`. Strings are UTF-8.
- A received X25519 result of 32 zero bytes (a low-order peer key) aborts the
  exchange. Private keys are fresh for every pairing and every login, and come
  from a secure random source that fails closed (PROTOCOL.md §4.5).
- MACs and proofs are compared in constant time. Codes, keys, proofs and
  secrets are never logged.
- Before login, messages are JSON text frames in the v1 envelope (requests
  with `id`, `method`, `params`), without `seq` and `mac`. Binary values are
  lowercase hex.
- Negotiation: a v2 server lists `"2.0-draft"` in the hello's
  `protocol_versions`. A client that wants v2 uses the `auth.v2.*` methods. A
  server that offers v2 MAY refuse v1 `auth.*` (`CAPABILITY_UNAVAILABLE`), so
  that a downgrade is impossible once the user has turned v1 off.

## 3. Pairing

### 3.1 The code

The provider draws **60 random bits** and writes them as 12 symbols of
Crockford base32 (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`, 5 bits each, most
significant first). It shows them in groups of four, for example
`QV4R-CHA3-HHPA`, with the client name, on its local output channel, as in v1
(§4.2; §10.4 for the TV screen).

The client normalizes what the user types:
- upper case;
- `-` and spaces removed;
- `O` → `0`, `I` and `L` → `1`.

Anything else, or a length other than 12, is refused locally and nothing is
sent. The code is used for one pairing only.

### 3.2 Messages

1. `auth.v2.pair.begin` `{client_name, client_kind, requested_scopes[], client_public}`
   → `{pairing_id, server_public, expires_in_ms}`.
   - The server shows the code.
   - `client_name` follows the v1 display-safe rule.
   - The public keys are 64 hex characters.
2. Both sides compute:
   - `T = SHA-256("NOVA-v2 pair" || lp(pairing_id) || lp(client_name) || lp(client_kind) || lp(join(",", requested_scopes)) || lp(client_public) || lp(server_public))`.
     Both sides hash the same `client_name`: a v2 server rejects a name that
     the display-safe rule would change (`INVALID_REQUEST`) instead of cleaning
     it.
   - `shared = X25519(own_private, peer_public)`.
   - `k_c2s || k_s2c = HKDF-Expand(HKDF-Extract(salt = T, ikm = shared), "NOVA-v2 pair keys", 64)`.
3. `auth.v2.pair.complete` `{pairing_id, client_proof}` with
   `client_proof = HMAC(k_c2s, "NOVA-v2 client confirm" || T || code)`.
   - `code` is the 12 canonical ASCII symbols.
   - The server checks the proof. It allows **one** wrong proof per pairing:
     the pairing is then cancelled, and the failure counts toward the v1
     limit of failed authentication attempts.
4. → `{server_proof, sealed}`:
   - `server_proof = HMAC(k_s2c, "NOVA-v2 server confirm" || T || code)`;
   - `sealed = ChaCha20-Poly1305(k_s2c, nonce = 12 zero bytes, aad = "NOVA-v2 device" || T, plaintext)`;
   - `plaintext` is the compact JSON `{"device_id", "device_secret" (64 hex), "granted_scopes"}`;
   - `k_s2c` encrypts this single message only, so the fixed nonce is never
     reused.
5. The client checks `server_proof` before it opens `sealed`. If either
   fails, it stores nothing and tells the user that the pairing failed. The
   server closes the connection after the response. Login uses a new
   connection.

### 3.3 Why the code is long

The code is not derived from the transcript. A short authentication string
compared by the user would prove the absence of a man in the middle, but not
that the user approved. A client that pairs by itself can compute such a
string too, and the console has no input in which the user could say no.

The code is therefore the user's approval, as in v1, and must stay secret
from anyone without local access. An active man in the middle learns
`client_proof` under a key it shares with the client. It can then search the
code offline, but only for as long as the pairing lives: 120 s on the server,
plus however long the client waits for `server_proof`.

60 bits makes that search infeasible: about 1.15 × 10^18 HMACs, or more than
10^16 per second to finish in two minutes. A passive observer has nothing to
search, because it does not know `shared`.

The cost is a code of 12 symbols instead of 6 digits. A balanced PAKE (CPace
or SPAKE2) would keep 6 digits with the same guarantees, at the price of
hash-to-curve or edwards25519 arithmetic. That is open question Q1 (§7).

### 3.4 What each attacker gets

| Attacker | v1 | v2 draft |
|---|---|---|
| Records the pairing | `device_secret`, and the code in under a second | nothing |
| Man in the middle during the user's pairing | the device credentials | at most one guess at 2^-60, then the pairing is cancelled |
| Reads the code on a non-local channel (L3) | can pair | can pair (unchanged) |

## 4. Login

On a new connection, after the hello:

1. `auth.v2.login.begin` `{device_id, client_public}`.
2. The server looks up `device_secret` (32 bytes) and computes:
   - `T = SHA-256("NOVA-v2 login" || lp(device_id) || lp(client_public) || lp(server_public))`;
   - `shared = X25519(...)`;
   - `k_c2s || k_s2c || k_confirm = HKDF-Expand(HKDF-Extract(salt = device_secret, ikm = shared), "NOVA-v2 session" || T, 96)`.
3. → `{server_public, server_proof}` with
   `server_proof = HMAC(k_confirm, "NOVA-v2 server login" || T)`.
   - For an unknown `device_id` the server answers as v1 does
     (`UNAUTHENTICATED`, counted toward the limit).
   - The client checks the proof, and closes the connection and gives up if
     it is wrong.
4. `auth.v2.login.finish` `{client_proof}` with
   `client_proof = HMAC(k_confirm, "NOVA-v2 client login" || T)`.
   - Wrong proof → `UNAUTHENTICATED` (counted) and close.
   - Right proof → from then on every message in both directions is a record
     (§5). The first server record (counter 0) is the login result
     `{"id":null,"result":{session_expires_in_ms, granted_scopes, ...}}`, with
     the v1 `auth.login` result shape.

The ephemeral keys give forward secrecy. Mixing in `device_secret` makes the
exchange mutual: only the paired client and the server that paired it can
derive `k_confirm`.

## 5. Records

- After login, every message is one WebSocket **binary** message:
  `counter (8 bytes, big-endian) || ChaCha20-Poly1305(key, nonce = 4 zero bytes || counter, aad = "NOVA-v2 record" || counter, plaintext)`.
- Keys and counters:
  - The client sends with `k_c2s` and the server with `k_s2c`.
  - Each direction has its own counter, starting at 0 and increasing by
    exactly 1.
- The receiver accepts only the next counter. A different counter, a failed
  tag, a message shorter than 24 bytes or a text frame after login closes the
  connection (1002) without an answer.
- Plaintext:
  - the UTF-8 JSON of a v1 request, response or event;
  - requests drop `seq` and `mac`, because records already give integrity and
    order (v1 `REPLAY_DETECTED` cannot happen);
  - the v1 message size limit (§1) applies to the binary message, so the
    plaintext is at most 24 bytes shorter.
- After 2^32 records in one direction, the sender closes the connection, and
  the client logs in again. No rekeying is defined.
- Session expiry, revocation and rate limits are as in v1. Their id-null
  errors are records, so they can no longer be forged (L2).

## 6. Test vectors

`v2-draft.json` has:
- the published vectors used to check the primitives: RFC 7748 §5.2 and §6.1,
  the RFC 8439 §2.8.2 tag, and RFC 5869 A.1;
- a full pairing: fixed keys, transcript, shared secret, keys, both proofs,
  the sealed credentials, a wrong-code proof, and normalization cases for
  typed codes;
- two low-order peer keys that must be refused;
- a login: transcript, keys and both proofs;
- four records (the login result first);
- six records that must be rejected: replayed, counter changed, ciphertext
  bit flipped, tag bit flipped, the other direction's key, truncated.

The fixed private keys and secrets are test inputs derived from labels. Real
peers draw them at random.

## 7. Open questions for review

- **Q1.** A 12-symbol code (60 bits), or a PAKE with 6 digits (CPace over
  X25519 with Elligator2, or SPAKE2 on edwards25519)? A PAKE is better for the
  user on a TV remote, but needs more than the primitives above.
- **Q2.** Should `requested_scopes` and the granted scopes be sealed instead
  of being visible in the pairing request? They are visible but authenticated
  in v2.
- **Q3.** L5: a server could store `HKDF(device_secret)` per purpose instead
  of the secret itself. It would still be a password-equivalent.
- **Q4.** Should v2 servers refuse v1 by default once a v2 client has paired?
  This draft leaves it to the user (§2).
- **Q5.** Is it worth rekeying, or is the 2^32 bound and a new login enough
  for a console session that lasts 1 h at most?
