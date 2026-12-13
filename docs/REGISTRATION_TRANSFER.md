# OrbisLink registration transfer — `orbislink-transfer/1`

Status: **draft, version 1.** By the user's decision, both apps turn it on in
their testing builds (OrbisLink testing builds, OrbisLinkTV `-dev.N`
pre-releases), marked experimental there. Stable releases keep it off until it
has run between a real OrbisLinkTV and OrbisLink with a real console, and an
independent review has no open points.

> **This is not part of NOVA Bridge.** It is a separate protocol between two
> apps, OrbisLink (desktop, Qt/C++) and OrbisLinkTV (Android TV, Kotlin). It
> shares no port, message, key or code with the Bridge protocol in
> [PROTOCOL.md](PROTOCOL.md), and a NOVA Bridge implementation has nothing to
> do for it. It lives in NOVA-SDK only because this repository keeps the
> ecosystem's wire contracts and test vectors.

`orbislink-transfer/1` moves **one existing** PlayStation Remote Play
registration from OrbisLink on a computer (the **PC**, sender) to OrbisLinkTV
on an Android TV (the **TV**, receiver) over the local network, so that the TV
can stream from the console without registering with a new PIN. It is
LAN-only. Apart from the handshake, the only thing the TV ever sends is the
user's answer.

Test vectors: `protocol/testvectors/transfer-v1.json`. Reference
implementation and vector generator: `protocol/testvectors/gen_transfer_v1.py`
(§11).

## 1. Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this
document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174)
when, and only when, they appear in all capitals, as shown here.

- `||` is concatenation. Every integer on the wire is unsigned and big-endian.
- A label such as `"OLTR1 commit"` stands for its ASCII bytes, with no length
  prefix and no terminator.
- Hex in this document and in the vectors is lowercase unless a field says
  otherwise.
- **Close** means: close the TCP connection, end the session and wipe its
  secrets (§9).
- User-visible strings are given in Portuguese, as the apps show them, with an
  English gloss; apps translate them like the rest of their interface.

Terms:
- **Window**: the period, opened by the user on the TV with "Receber registo do
  PC" ("Receive registration from PC"), in which the TV announces itself and
  accepts one on-link connection (§3.2). It ends 120 s after it opened; a
  session it accepted may outlast it (§6.3).
- **Session**: one TCP connection and the exchange on it. A window has at most
  one session.
- **SAS** (short authentication string): the 6-digit code the TV shows and the
  user types on the PC.
- **Confirmation code** (`conf`): the 4-digit code the PC shows once the SAS
  has matched, and the user types on the TV to save the registration.

## 2. Overview

```
 TV (receiver)                                   PC (sender)
 user opens the window; every 1 s
 UDP announcement ─────────────────────────────▶ list of TVs              §3
                   ◀────────────── TCP connect ── user picks a TV or types its address
 first on-link connection: closes its listener, stops announcing
 TV_COMMIT ────────────────────────────────────▶ (commitment to tv_pub, tv_nonce)
           ◀──────────────────────────────────── PC_HELLO  (pc_pub, pc_nonce)
 TV_REVEAL ────────────────────────────────────▶ checks the commitment
 shows the SAS                                   user types the SAS; at most 3 wrong tries
           ◀──────────────────────────────────── PC_SEALED (only after a match; always 2064 bytes)
 step 1: asks for the confirmation code         shows the confirmation code and tv_name
 user types it; at most 3 wrong tries
 step 2: shows the names, Cancel focused
 TV_RESULT ────────────────────────────────────▶ shows the answer
 close                                           close
```

## 3. Discovery

### 3.1 Announcements (TV)
- While the window is open and no connection has been accepted, the TV MUST
  send an announcement every 1 s to UDP port **7720** on each of its LAN
  interfaces (§3.2) that has an IPv4 address: to that interface's directed
  broadcast address and to the limited broadcast address `255.255.255.255`,
  from a socket bound to that interface's address. It MUST NOT announce on any
  other interface (loopback, point-to-point, VPN). Announcements are IPv4 only.
- An announcement is a UTF-8 JSON object of at most 256 bytes:
  `{"oltr":1,"name":"<tv name>","port":<tcp port>}`. `name` is the TV's name
  (§7, 1..96 bytes); `port` is the TCP port the TV listens on (§3.2). The TV
  MUST write it compactly, with non-ASCII characters as raw UTF-8 rather than
  `\u` escapes; a valid name then always fits (at most 225 bytes).
- The TV only sends broadcasts, so it needs no Android `MulticastLock` (that
  lock is for receiving); it enables `SO_BROADCAST` on its socket. A send that
  fails on one interface does not end the window.
- Announcements are unauthenticated and carry nothing secret (§10.4).

### 3.2 Listening and accepting (TV)
- The TV listens on TCP port **7721**. If that port is in use, it listens on
  any free port and announces and shows that one.
- The TV MUST show its IPv4 address and port on screen (for example
  `192.0.2.20:7721`) for manual entry on networks that drop broadcasts.
- **LAN only.** The TV MUST accept a connection only when all three rules
  below hold, with its interfaces and addresses as they are when the
  connection arrives. An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`), source
  or local, is first read as the IPv4 address it carries.
  1. The **arrival interface**, the interface that owns the accepted socket's
     local address, is a **LAN interface**: up, and neither loopback nor
     point-to-point (VPN and other tunnel interfaces are point-to-point).
  2. The source is not one of the TV's own addresses, on any interface (that
     would be another app on the TV).
  3. The source is on-link **on the arrival interface**:
     - an IPv4 address inside the prefix (address and prefix length) of an
       IPv4 address of the arrival interface, other than that prefix's network
       and broadcast addresses (for prefixes up to /30);
     - an IPv6 address inside the /64 of an IPv6 address of the arrival
       interface, whatever that address's own prefix length; or
     - an IPv6 link-local address (`fe80::/10`), whose scope is then the
       arrival interface, a LAN interface by rule 1.

  A source that is on-link only on another of the TV's interfaces does not
  count. On Android the arrival interface is
  `NetworkInterface.getByInetAddress(socket.localAddress)`; `isUp()`,
  `isLoopback()`, `isPointToPoint()` and `interfaceAddresses` give the rest.
- The TV MUST close a connection that breaks these rules at once, without
  sending anything (no TV_COMMIT, no ABORT). It does **not** use up the window:
  the TV keeps listening and announcing.
- The first connection that passes is the one the TV accepts. It MUST then
  immediately close its listening socket and stop announcing. Any other
  connection, including one the operating system already completed in the
  accept backlog, is closed without an answer. One session per window.

Examples (normative; `source_addresses` in the vectors has the same cases,
and `--check` fails if this table differs). The TV's interfaces: `wlan0`
(up) with `192.0.2.20/24`, `fe80::20/64` and `2001:db8:1:2::20/64`; `eth0`
(up) with `198.51.100.7/25` and `2001:db8:5:600::7/56`; `tun0` (up,
point-to-point) with `2001:db8:99::2/64` and `fe80::99/64`; `lo` (loopback)
with `127.0.0.1/8` and `::1/128`. "Local" is the accepted socket's local
address, which names the arrival interface.

| Source | Local | Verdict | Why |
|---|---|---|---|
| `192.0.2.33` | `192.0.2.20` | accept | inside 192.0.2.0/24 of wlan0, the arrival interface |
| `198.51.100.126` | `198.51.100.7` | accept | inside 198.51.100.0/25 of eth0 |
| `198.51.100.128` | `198.51.100.7` | reject | outside 198.51.100.0/25 |
| `198.51.100.33` | `192.0.2.20` | reject | inside eth0's prefix, but arrived on wlan0 |
| `192.0.2.255` | `192.0.2.20` | reject | broadcast address of 192.0.2.0/24 |
| `192.0.2.0` | `192.0.2.20` | reject | network address of 192.0.2.0/24 |
| `192.0.2.20` | `192.0.2.20` | reject | the TV's own address |
| `::ffff:192.0.2.33` | `::ffff:192.0.2.20` | accept | IPv4-mapped: read as 192.0.2.33 to 192.0.2.20 |
| `::ffff:198.51.100.200` | `::ffff:198.51.100.7` | reject | IPv4-mapped: read as 198.51.100.200, outside 198.51.100.0/25 |
| `::ffff:127.0.0.1` | `::ffff:192.0.2.20` | reject | IPv4-mapped: read as 127.0.0.1, outside 192.0.2.0/24 |
| `::192.0.2.33` | `2001:db8:1:2::20` | reject | IPv4-compatible form: an IPv6 address outside wlan0's /64s |
| `64:ff9b::c000:221` | `2001:db8:1:2::20` | reject | NAT64 form of 192.0.2.33: outside wlan0's /64s |
| `fe80::1234` | `fe80::20` | accept | link-local, arrived on wlan0 |
| `febf::1` | `fe80::20` | accept | inside fe80::/10, arrived on wlan0 |
| `fe80::1` | `fe80::99` | reject | link-local, but arrived on tun0 (point-to-point) |
| `fec0::1` | `2001:db8:1:2::20` | reject | deprecated site-local: not link-local, outside wlan0's /64s |
| `2001:db8:1:2::abcd` | `2001:db8:1:2::20` | accept | inside 2001:db8:1:2::/64 of wlan0 |
| `2001:db8:1:2::abcd` | `2001:db8:99::2` | reject | inside wlan0's /64, but arrived on tun0 |
| `2001:db8:1:2::20` | `2001:db8:1:2::20` | reject | the TV's own address |
| `2001:db8:1:3::abcd` | `2001:db8:1:2::20` | reject | outside the /64s of wlan0 |
| `2001:db8:5:600::99` | `2001:db8:5:600::7` | accept | inside 2001:db8:5:600::/64, the /64 of eth0's 2001:db8:5:600::7/56 |
| `2001:db8:5:6ff::1` | `2001:db8:5:600::7` | reject | inside eth0's /56 but outside the /64 of its address |
| `2001:db8:99::1` | `2001:db8:99::2` | reject | arrived on tun0 (point-to-point) |
| `127.0.0.1` | `127.0.0.1` | reject | arrived on lo (loopback) |
| `::1` | `::1` | reject | arrived on lo (loopback) |

### 3.3 Receiving announcements (PC)
- While its "Enviar registo para a TV" ("Send registration to TV") dialog is
  open, the PC listens on UDP port 7720.
- The PC MUST ignore a datagram that is over 256 bytes, is not a UTF-8 JSON
  object, has a member name twice, has an `oltr` other than the integer 1, a
  `name` that breaks §7, or a `port` that is not an integer in 1..65535.
  Unknown members are ignored. `announcements` in the vectors pins these.
- The TV's address is the datagram's source address. The PC SHOULD list each
  address and port once and drop entries not heard for 3 s.
- The announced name is unauthenticated. The PC's list MUST lead each entry
  with the address and port, the name after it as a secondary label. Once
  connected, the PC MUST NOT show any `tv_name` until the SAS has matched
  (§6.2): before that it names the TV by its address. After the match it
  shows the `tv_name` from TV_COMMIT, which the SAS check covers (it is part
  of `th`), never the announced one.

### 3.4 Manual entry (PC)
The user types the address the TV shows: an IP literal and an optional port
(default 7721; an IPv6 literal with a port is written in brackets). Manual
entry is the fallback when a router blocks broadcasts or isolates clients
(§10.4). It does not reach a TV on another subnet: the TV takes only on-link
connections (§3.2).

## 4. Transport and framing

### 4.1 Frames
One TCP connection per session; the PC connects to the TV. There is no TLS:
confidentiality and integrity come from §5. Both directions carry frames:

```
frame = type (1 byte) || len (2 bytes, big-endian, at most 4096) || body (len bytes)
```

| Type | Name | From | Body | `len` |
|---|---|---|---|---|
| `0x01` | TV_COMMIT | TV | `"OLTR"` \|\| version `0x01` \|\| commit (32) \|\| name_len (1) \|\| tv_name | 38 + name_len (39..134) |
| `0x02` | PC_HELLO | PC | pc_pub (65) \|\| pc_nonce (32) \|\| name_len (1) \|\| pc_name | 98 + name_len (99..194) |
| `0x03` | TV_REVEAL | TV | tv_pub (65) \|\| tv_nonce (32) | 97 |
| `0x04` | PC_SEALED | PC | ciphertext (2048) \|\| tag (16) of the padded payload (§5.5, §8.1) | 2064 |
| `0x05` | TV_RESULT | TV | ciphertext (1) \|\| tag (16) of the status byte (§5.5) | 17 |
| `0x7F` | ABORT | either | reason (1) (§4.3) | 1 |

- `"OLTR"` is the bytes `4f 4c 54 52`. `name_len` is the byte length of the
  UTF-8 name that follows, 1..96.
- Public keys are uncompressed SEC1 P-256 points (§5.2); nonces are 32 bytes.
- TV_RESULT status: `0x01` saved, `0x02` declined.

### 4.2 Order and checks
Each side expects one frame type at a time:

| Side | Waiting | Expects |
|---|---|---|
| PC | after connecting | TV_COMMIT |
| TV | after sending TV_COMMIT | PC_HELLO |
| PC | after sending PC_HELLO | TV_REVEAL |
| TV | after sending TV_REVEAL | PC_SEALED |
| PC | while the user types the code | nothing |
| PC | after sending PC_SEALED | TV_RESULT |
| TV | while the user answers | nothing |

ABORT is accepted at any time. A receiver MUST handle each frame in this order
and stop at the first failure:

1. Read the 3-byte header. A connection that ends inside it fails
   (`protocol`). If `len` > 4096: fail (`protocol`) without reading the body.
2. If the type is ABORT and `len` ≠ 1: close without sending anything and
   without reading further (a malformed ABORT is handled like a valid one).
3. If the type is neither ABORT nor the one expected now (including any frame
   while nothing is expected): fail (`protocol`).
4. Read exactly `len` bytes. A connection that ends inside a frame fails
   (`protocol`).
5. If the type is ABORT: close without sending anything (§4.3).
6. Check the body:
   - **TV_COMMIT** (PC): `len` ≥ 5 and magic `"OLTR"`, else `protocol`; version
     `0x01`, else `unsupported_version`; then 1 ≤ name_len ≤ 96 and
     `len` = 38 + name_len, else `protocol`; then tv_name (§7), else `protocol`.
     Magic and version come first so that a later version may change the rest
     of the layout.
   - **PC_HELLO** (TV): 1 ≤ name_len ≤ 96 and `len` = 98 + name_len, else
     `protocol`; pc_name (§7), else `protocol`; pc_pub (§5.2), else
     `invalid_public_key`.
   - **TV_REVEAL** (PC): `len` = 97, else `protocol`; the commitment (§5.3),
     else `commitment_mismatch`; tv_pub (§5.2), else `invalid_public_key`.
   - **PC_SEALED** (TV): `len` = 2064, else `protocol`; AES-GCM verification
     (§5.5), else `decryption_failed`; the payload (§8), else
     `invalid_payload`.
   - **TV_RESULT** (PC): `len` = 17, else `protocol`; AES-GCM verification,
     else `decryption_failed`; status `0x01` or `0x02`, else `protocol`.

On any failure the receiver MUST close; before closing it SHOULD send ABORT
with the reason named above (best effort: it does not wait for anything). The
negative test vectors pin the reason for each case.

### 4.3 ABORT
| Reason | Name | Sent when |
|---|---|---|
| `0x00` | `unspecified` | any failure not listed below |
| `0x01` | `cancelled` | the user cancelled |
| `0x02` | `timeout` | a limit in §6.3 passed |
| `0x03` | `protocol` | a frame broke §4, or a name in a frame broke §7 |
| `0x04` | `unsupported_version` | TV_COMMIT has a version other than `0x01` |
| `0x05` | `commitment_mismatch` | TV_REVEAL does not open the commitment |
| `0x06` | `invalid_public_key` | the peer's public key fails §5.2 |
| `0x07` | `wrong_code` | the user typed a wrong SAS for the third time (PC) |
| `0x08` | `decryption_failed` | PC_SEALED or TV_RESULT fails AES-GCM verification |
| `0x09` | `invalid_payload` | the payload breaks §8 |
| `0x0A` | `storage_failed` | the TV could not save a registration the user accepted |

ABORT is plaintext and unauthenticated: anyone who can inject into the TCP
stream can send one. Receiving ABORT MUST only close the session: the receiver
answers nothing, saves, deletes and retries nothing because of it, and treats
an unknown reason as `0x00`. An ABORT whose `len` is not 1 is handled the same
way (§4.2). It MAY show the reason to the user, but only as what the peer
reported. A peer MUST NOT answer ABORT with ABORT.

## 5. Cryptography

### 5.1 Primitives and labels
Only standard primitives are used: SHA-256 (FIPS 180-4), HMAC-SHA256
(RFC 2104), HKDF-SHA256 (RFC 5869), ECDH on P-256 (secp256r1; the shared
secret is the 32-byte big-endian x-coordinate, as in SEC 1 §3.3.1) and
AES-256-GCM (NIST SP 800-38D, 12-byte IV, 16-byte tag).

| Use | Label |
|---|---|
| commitment | `OLTR1 commit` |
| transcript hash | `OLTR1 transcript` |
| PC → TV key | `OLTR1 pc->tv` |
| TV → PC key | `OLTR1 tv->pc` |
| SAS | `OLTR1 sas` |
| confirmation code | `OLTR1 confirm` |

### 5.2 Ephemeral keys, nonces and key validation
- For every session each side MUST generate a fresh P-256 key pair and a fresh
  32-byte nonce with a cryptographically secure random generator. If the
  generator fails, the side MUST NOT start the session (the TV does not open
  the window, the PC does not connect) and MUST NOT fall back to a weaker
  source. The TV generates its pair and nonce when the window opens.
- Ephemeral private keys and nonces MUST NOT be persisted.
- A public key travels as `0x04 || x (32) || y (32)`. Each side MUST check the
  peer's key before using it: exactly 65 bytes, first byte `0x04`, `x < p` and
  `y < p`, and `y² ≡ x³ − 3x + b (mod p)` with the P-256 `p` and `b`. This
  also rejects the point at infinity, which has no uncompressed encoding
  (SEC 1 encodes it as the single byte `0x00`). P-256 has cofactor 1, so no
  subgroup check is needed. An implementation MAY leave these checks to its
  library only if the library is documented to make all of them; either way it
  MUST reject the `tv-pub-*` and `pc-pub-not-on-curve` vectors.

### 5.3 Commitment
```
commit = SHA-256("OLTR1 commit" || tv_pub || tv_nonce)
```
The TV sends `commit` in TV_COMMIT before it has received anything from the
PC, and opens it with TV_REVEAL only after it has received PC_HELLO. The PC
MUST recompute `commit` from TV_REVEAL and compare it with the one in
TV_COMMIT before it uses `tv_pub`; on a mismatch it closes with
`commitment_mismatch`.

### 5.4 Transcript, keys and SAS
```
th   = SHA-256("OLTR1 transcript" || frame1 || frame2 || frame3)
Z    = ECDH(own private key, peer public key)          32 bytes
PRK  = HKDF-Extract(salt = th, IKM = Z)                = HMAC-SHA256(key = th, message = Z)
k_pc = HKDF-Expand(PRK, "OLTR1 pc->tv", 32)
k_tv = HKDF-Expand(PRK, "OLTR1 tv->pc", 32)
sas8 = HKDF-Expand(PRK, "OLTR1 sas", 8)
SAS  = (sas8 read as a big-endian unsigned 64-bit integer) mod 1 000 000,
       written as exactly 6 ASCII digits with leading zeros
conf8 = HKDF-Expand(PRK, "OLTR1 confirm", 8)
conf  = (conf8 read as a big-endian unsigned 64-bit integer) mod 10 000,
       written as exactly 4 ASCII digits with leading zeros
```
`frame1`, `frame2` and `frame3` are the complete TV_COMMIT, PC_HELLO and
TV_REVEAL frames, header included, byte for byte as sent. The vectors give
the wrong values that common mistakes produce: salt and IKM swapped, `sas8`
and `conf8` read little-endian, and a SAS without its leading zeros (`864`
instead of `000864`). The SAS and `conf` are always written with ASCII digits,
whatever the user's locale (Kotlin: `String.format(Locale.ROOT, "%06d", n)`).

### 5.5 Sealing
```
PC_SEALED body = AES-256-GCM(key = k_pc, IV = 12 zero bytes, aad = th || 0x04, plaintext = padded payload, §8.1)
TV_RESULT body = AES-256-GCM(key = k_tv, IV = 12 zero bytes, aad = th || 0x05, plaintext = status byte)
```
The body is the ciphertext followed by the 16-byte tag.

- **One message per key.** k_pc MUST encrypt only the one PC_SEALED and k_tv
  only the one TV_RESULT of their session. A side MUST NOT encrypt anything
  else under either key, resend under it with another plaintext, or reuse a
  key across sessions; to send again it starts a new session. This is what
  makes the fixed zero IV safe: the keys are new in every session (`Z` and
  `th` are), and each (key, IV) pair is used once.
- A receiver MUST verify the tag before it uses any of the plaintext, and MUST
  NOT use, show or log anything from a frame that fails.
- The type byte in the aad ties each ciphertext to its frame type; `th` ties
  it to the session.

### 5.6 Entering the codes
The user types the SAS on the PC and the confirmation code on the TV. Both
apps treat an entry the same way:
- ASCII spaces (U+0020) are removed. What remains MUST be exactly 6 (SAS) or
  4 (`conf`) ASCII digits `0`–`9`. Anything else (another length, a letter,
  another space character, digits of another script) is **malformed**: it is
  not compared, does not count as a try, and the app asks again.
- A well-formed entry is compared with the expected code in constant time. A
  different code is a **wrong** try.

`codes` in the vectors pins these verdicts.

On the PC, at the **third** wrong SAS the PC MUST send ABORT `0x07` and close.
The PC MUST NOT send PC_SEALED before a match, and sends nothing on a wrong
entry before the third. A typed code is compared only with the SAS of the
session in which the PC asked for it: the PC MUST NOT reconnect on its own,
and MUST NOT carry a typed code over to another session.

On the TV, at the **third** wrong confirmation code the TV sends TV_RESULT
`0x02` (declined) and closes (§6.1).

## 6. Session flow

### 6.1 TV
1. The user opens "Receber registo do PC". The TV generates its key pair and
   nonce (§5.2) and computes `commit`, starts listening (§3.2) and announcing
   (§3.1), and shows its name, address and port, and the time left. The window
   ends 120 s after this step.
2. If the window ends before an on-link connection: the TV stops announcing,
   closes the listener and says that the time ran out.
3. On the first on-link connection (§3.2) the TV sends TV_COMMIT and waits up
   to 30 s for PC_HELLO. (Connections from other sources were closed unanswered
   and changed nothing.)
4. On a valid PC_HELLO it sends TV_REVEAL, derives the values in §5.4 and
   shows the SAS large, with "escreva este código no PC" ("type this code on
   the PC") and the `pc_name` (§7).
5. It waits for PC_SEALED until the later of the window's end and 60 s after
   it sent TV_REVEAL, so that a connection accepted near the end of the window
   still leaves the user time to type the code.
6. On PC_SEALED it verifies and validates the payload (§5.5, §8), then opens
   the dialog in **two steps**. One 60 s answer limit covers both.
   - **Step 1, the code.** It shows only the TV's own fixed text and the
     `pc_name`, and **no text derived from the payload** (no console or
     account name): "\<pc_name\> quer enviar um registo. Escreva o código de
     confirmação que o PC mostra." ("\<pc_name\> wants to send a
     registration. Type the confirmation code the PC shows."), and "Confirme
     só se acabou de escrever este código no PC e o PC está à espera."
     ("Confirm only if you have just typed this code on your PC and the PC is
     waiting."). The SAS SHOULD stay visible. Below them: an on-screen keypad,
     "Cancelar" (focused when the step opens) and "Continuar" ("Continue").
     "Continuar" takes the typed code (§5.6). On a wrong code it shows "Código
     errado. Restam \<n\> tentativas." ("Wrong code. \<n\> tries left.") and
     clears the entry; a malformed entry is not counted. The payload names
     are kept out of this step because a rogue sender knows its own `conf`
     and could write it into them (§10.2).
   - **Step 2, after a match.** It asks "Guardar o registo de \<consola\>
     (\<conta\>) enviado por \<pc_name\>?" ("Save the registration of
     \<console\> (\<account\>) sent by \<pc_name\>?"), where \<consola\> is
     `console.name` (or "PS5" / "PS4" when it is empty) and \<conta\> is
     `account.name`, with **Cancelar focused** when the step opens, then
     "Guardar". If the TV already holds a registration with the same
     `host_id` and `account.id`, the step MUST also say "Substitui o registo
     existente de \<apelido\> (\<conta\>)" ("Replaces the existing
     registration of \<nickname\> (\<account\>)"), where \<apelido\> is the
     **stored** registration's `nickname` (or "PS5" / "PS4" from its stored
     `isPs5` when empty) and \<conta\> is `account.name` (the account is the
     same one).
7. **Exactly one terminal answer**, across both steps: the first of these
   events ends the dialog, the TV seals at most one TV_RESULT (`k_tv` encrypts
   once, §5.5), and every later event is ignored:
   - "Guardar" in step 2: the TV stores the registration (§8.4). If that
     succeeds it sends TV_RESULT `0x01`; if it fails it sends ABORT `0x0A` and
     shows the error.
   - The third wrong code in step 1: TV_RESULT `0x02`; step 2 is never shown.
   - "Cancelar" or Back in either step, or no answer within 60 s of the
     dialog opening: TV_RESULT `0x02`; nothing is stored.
   - ABORT arrives or the connection closes: the TV dismisses the dialog,
     stores nothing and sends nothing.
8. The TV closes. Any failure at any step also closes, and ends the window;
   another transfer needs a new window, with new keys and nonce.

### 6.2 PC
1. The user starts "Enviar registo para a TV" from one registration (one
   console and one account). The PC offers only registrations that §8.3 can
   send. The checkbox "incluir o código de acesso" ("include the passcode") is
   **off** every time the dialog opens (it is not remembered) and enabled only
   when a 4-digit passcode exists (§8.3).
2. The user picks an announced TV or types its address (§3). The PC generates
   its key pair and nonce (§5.2) and connects.
3. It receives and checks TV_COMMIT, sends PC_HELLO, receives and checks
   TV_REVEAL and derives the values in §5.4.
4. It asks: "Enviar \<consola\> (\<conta\>) para a TV em \<endereço\>: escreva
   o código mostrado na TV" ("Send \<console\> (\<account\>) to the TV at
   \<address\>: type the code shown on the TV"), with the address it connected
   to and **no `tv_name`** (§3.3), and compares (§5.6). On a wrong code it says "Código errado. Restam \<n\> tentativas."
   ("Wrong code. \<n\> tries left."); on a malformed entry, "Escreva os 6
   algarismos que a TV mostra" ("Type the 6 digits the TV shows"); after the
   third wrong code, "Código errado três vezes: envio cancelado." ("Wrong code
   three times: sending cancelled.").
5. On a match it builds the payload (§8), sends PC_SEALED, wipes the plaintext
   and `k_pc`, and shows "Confirme em \<tv_name\> com o código \<conf\>"
   ("Confirm on \<tv_name\> with the code \<conf\>"), with `conf` (§5.4)
   large and the `tv_name` from TV_COMMIT, now verified. The PC MUST show
   `conf` only in a session whose SAS matched, and stops showing it when the
   session ends.
6. It shows the TV's answer: `0x01` "Registo guardado na TV" ("Registration
   saved on the TV"), `0x02` "A TV recusou o registo" ("The TV declined the
   registration"). If instead the answer fails verification, does not come in
   time, the connection closes, or an ABORT arrives (an unauthenticated ABORT
   cannot prove the outcome, §4.3), the PC MUST NOT claim either outcome: "Sem
   resposta válida da TV: veja na TV se o registo foi guardado." ("No valid
   answer from the TV: check on the TV whether the registration was saved.")
7. The PC closes. Whatever it is waiting for, it closes (ABORT `timeout`) 180 s
   after it received TV_REVEAL, with the "no valid answer" message if it had
   sent PC_SEALED. That is the longest the TV can take: PC_SEALED by 120 s
   after TV_REVEAL at the latest (§6.1 step 5), then 60 s for the answer.

If the connection is refused or closed before TV_COMMIT, the PC says that the
TV did not accept it: the TV may be busy with another sender ("TV ocupada"),
its window may be closed, the address may be wrong, or the PC may not be on
the TV's network (§3.2). The PC cannot tell these apart.

### 6.3 Limits
| Who | Waits for | Limit | On expiry |
|---|---|---|---|
| TV | an on-link connection | the end of the window, 120 s after it opened | stop listening and announcing |
| TV | PC_HELLO | 30 s after accepting | close (`timeout`) |
| TV | PC_SEALED | the later of the window's end and 60 s after TV_REVEAL | close (`timeout`) |
| TV | the user's answer, both steps (§6.1 steps 6–7) | 60 s after the dialog opened | TV_RESULT `0x02` |
| PC | the TCP connection | 10 s | error |
| PC | TV_COMMIT | 10 s after connecting | close (`timeout`) |
| PC | TV_REVEAL | 10 s after PC_HELLO | close (`timeout`) |
| PC | the user's code | the session limit below | — |
| PC | TV_RESULT | 90 s after PC_SEALED | close (`timeout`), "no valid answer" (§6.2) |
| PC | the whole session | 180 s after TV_REVEAL, whatever it waits for | close (`timeout`); "no valid answer" if PC_SEALED was sent |

Cancelling on either side at any point sends ABORT `0x01` and closes.

## 7. Names

These rules apply to `tv_name` and `pc_name` (frames and announcements) and to
`console.name` and `account.name` (payload).

- A name MUST be valid UTF-8 (RFC 3629: no overlong forms, no surrogates
  U+D800–U+DFFF, nothing above U+10FFFF). In the payload this applies after
  JSON unescaping: an escaped lone surrogate such as `"\ud800"` is invalid.
- A name MUST NOT contain a character of Unicode general category Cc
  (control), Cf (format: the bidi controls, zero-width characters, U+FEFF,
  the soft hyphen, tag characters), Cs (surrogate), Co (private use), Zl or
  Zp (U+2028, U+2029), nor a **noncharacter** (U+FDD0–U+FDEF and every code
  point ending in FFFE or FFFF). Other unassigned code points are allowed:
  the TV may run an older Unicode version (minSdk 28 has Unicode 10) than the
  PC, and both must give the same verdict.
- `tv_name` and `pc_name` MUST NOT contain a character of category Nd or No
  (digits of any script, superscripts, circled numbers), so that a name
  cannot show something that looks like a code (§10.2). `console.name` and
  `account.name` may.
- A non-empty name MUST contain at least one **visible** character: one of
  category L, N, P or S other than U+115F, U+1160, U+3164, U+FFA0 (Hangul
  fillers) and U+2800 (BRAILLE PATTERN BLANK), or an unassigned code point
  that is not a noncharacter (it may be assigned on the peer: U+1F970, from
  Unicode 11, is visible on both). Only `console.name` may be empty.
- The category is the one of the receiver's Unicode version (Kotlin
  `Character.getType`). Residual risk: a format character (Cf) assigned
  after the TV's Unicode version is unassigned there and passes; the
  one-line, clipped and isolated display below limits what it can do.
- Lengths, in UTF-8 bytes: `tv_name` and `pc_name` 1..96, `console.name`
  0..32, `account.name` 1..96.
- A receiver MUST reject a name that breaks these rules (§4.2, §8.2); the PC
  MUST ignore an announcement with such a name. `names` in the vectors pins
  the verdicts.
- A sender MUST only send names that pass. `tv_name` and `pc_name` are set by
  the user in the app's settings, which refuse a name that breaks these rules;
  they default to the neutral "OrbisLinkTV" and "OrbisLink PC". An app SHOULD
  NOT fill them in from the device, host or account name, which often holds a
  person's name and travels in clear (§10.4). Console and account names from
  a registration are cleaned (forbidden characters removed) and cut, at a
  character boundary, to the limit; §8.3 says what is sent when nothing
  visible remains.
- Before showing any name anywhere, including names from other sources (a
  stored console nickname, say), an app MUST remove those characters. It MUST
  show each name on one line, clipped (with an ellipsis) to the room it has,
  never wrapped or allowed to grow the layout, and SHOULD display it as an
  isolated run (its toolkit's bidi isolation), so that right-to-left text or
  stacked combining marks in a name cannot reorder or cover the text around
  it.
- Decoders that replace invalid input instead of failing do not meet the first
  rule: Kotlin's `String(bytes, Charsets.UTF_8)` replaces silently, so the TV
  decodes with a `CharsetDecoder` set to `CodingErrorAction.REPORT`.

## 8. Payload

### 8.1 Format
The PC_SEALED plaintext is a UTF-8 JSON object (RFC 8259), the **JSON text**,
followed by ASCII spaces (`0x20`) that pad it to **exactly 2048 bytes**.
PC_SEALED is therefore always 2064 bytes long, whatever the payload. (With the
limits of §7 and §8.2 the JSON text stays far below 2048 bytes.)

The PC MUST write the JSON text so that it is byte-exact with the vectors:
- it starts with `{` and ends with `}`; no byte order mark, and no whitespace
  between tokens;
- the members are exactly those below, in exactly this order: `v`, `console`
  (`name`, `host_id`, `ps5`, `target`, `regist_key`, `rp_key`,
  `rp_key_type`), `account` (`name`, `id`), then `address_hint` and
  `passcode` when present;
- non-ASCII characters are raw UTF-8, and only `"` and `\` are escaped (as
  `\"` and `\\`); valid names hold no other character that JSON requires
  escaping.

Receivers MUST accept any member order and any valid JSON escaping. Example
(vector `ps5-without-passcode`, with line breaks added and the padding left
out):

```json
{"v":1,
 "console":{"name":"Test PS5","host_id":"AABBCCDDEEFF","ps5":true,"target":1000100,
            "regist_key":"61316232633364340000000000000000",
            "rp_key":"00112233445566778899aabbccddeeff","rp_key_type":2},
 "account":{"name":"Player One","id":"CAcGBQQDAgE="},
 "address_hint":"192.0.2.10"}
```

### 8.2 Members and validation
| Member | JSON type | Required | Rule |
|---|---|---|---|
| `v` | integer | yes | `1` |
| `console` | object | yes | |
| `console.name` | string | yes | §7, 0..32 bytes |
| `console.host_id` | string | yes | exactly 12 uppercase hex digits |
| `console.ps5` | boolean | yes | `true` exactly when `target` ≥ 1000000 |
| `console.target` | integer | yes | one of 800, 900, 1000, 1000000, 1000100 |
| `console.regist_key` | string | yes | 32 lowercase hex digits (16 bytes); the first byte is not `0x00`, and after the first `0x00` byte every byte is `0x00` |
| `console.rp_key` | string | yes | 32 lowercase hex digits (16 bytes) |
| `console.rp_key_type` | integer | yes | 0..4294967295 |
| `account` | object | yes | |
| `account.name` | string | yes | §7, 1..96 bytes |
| `account.id` | string | yes | base64 (RFC 4648 §4 alphabet, with `=` padding) of exactly 8 bytes: 12 characters, canonical (encoding the decoded bytes gives the same text) |
| `address_hint` | string | no | an IPv4 address in dotted decimal without leading zeros, or an IPv6 address in any RFC 4291 §2.2 text form (the RFC 5952 form, upper or lower case, uncompressed, IPv4-mapped and embedded-IPv4 forms), without zone, port, brackets or whitespace; whether the TV uses it is §8.3 |
| `passcode` | string | no | exactly 4 ASCII digits |

The TV MUST reject the payload (`invalid_payload`) when:
- after its trailing spaces (`0x20`) are removed, the plaintext does not
  start with `{` and end with `}`: so a byte order mark, leading whitespace,
  and trailing whitespace other than the padding spaces are rejected;
- it is not valid UTF-8, or the JSON text is not one JSON object;
- any object, unknown ones included, has a member name twice, comparing names
  after unescaping (`"\u0076"` is `"v"`);
- any value anywhere, in unknown members too, is `null`;
- any string or member name anywhere has a lone surrogate escape;
- it nests deeper than 4: the top-level object is depth 1, so
  `{"x":{"y":[[1]]}}` is depth 4;
- it lacks a required member, has a member of another JSON type, or breaks a
  rule above. An optional member that is present but invalid is rejected, not
  ignored.

Integers are JSON numbers without fraction or exponent, and `-0` is not an
integer: `true`, `"1"`, `1.0`, `1e0` and `-0` are not integers. `NaN` and
`Infinity` are not JSON. Unknown members, at any level, are ignored and not
stored (but are subject to the rules above). A payload with `v` other than 1
is rejected; compatible additions add members instead. `payloads` in the
vectors pins these rules on plaintexts alone.

### 8.3 Field formats and conversions
Each field has one wire form that both apps convert to and from without loss.
OrbisLink keeps registrations in `registered-consoles.json` (members
`nickname`, `host_id`, `account_id`, `regist_key`, `rp_key`, `rp_key_type`,
`target`, `ps5`) and accounts and consoles in `settings.json`; OrbisLinkTV
keeps them as `RegisteredConsole` objects in its Keystore-encrypted store.

- **`console.host_id`**: the console's 6-byte MAC as 12 **uppercase** hex
  digits, the form both apps produce at registration (OrbisLink
  `bytesToHex(server_mac)`, OrbisLinkTV `"%02X"` per byte). The PC converts its
  stored `host_id` to uppercase (it compares host-ids case-insensitively, so a
  file may hold either case). The TV stores it as `hostId` unchanged.
- **`console.name`**: the console's nickname from registration (chiaki's
  32-byte `server_nickname` field; in practice at most 31 bytes). PC
  `nickname`, cleaned and cut to 32 bytes as in §7; if no visible character
  remains, the PC sends `""`. TV `nickname`. It may be empty.
- **`console.target`** and **`console.ps5`**: chiaki `ChiakiTarget` values. PC
  `target`; TV `target`. `ps5` is sent as `target ≥ 1000000`: OrbisLink reads
  its stored `ps5` as `ps5 || target is a PS5 target` because older versions
  saved `false`, and OrbisLinkTV sets `isPs5 = target ≥ 1000000`. Target 0
  (`CHIAKI_TARGET_PS4_UNKNOWN`) is refused: OrbisLink does not register
  without a target.
- **`console.regist_key`**: chiaki's `rp_regist_key` is a 16-byte field that
  holds the console's registration key as ASCII text, zero-padded (the console
  sends the hex of that text; in practice 8 hex characters). OrbisLink stores
  the text (the bytes before the first `0x00`); OrbisLinkTV stores the 16
  bytes. The wire form is the **16-byte field** as 32 lowercase hex digits.
  - PC → wire: the stored text's bytes (1..16 bytes, no `0x00`; otherwise the
    PC MUST NOT offer the registration), padded with `0x00` to 16 bytes, then
    hex. These are the 16 bytes OrbisLink hands to chiaki when it connects.
  - Wire → TV: the 16 decoded bytes, stored as `registKey`.
  - Wire → text: the bytes before the first `0x00`; the padding rule in §8.2
    makes this exact.
  - It is hex of text: the key text `a1b2c3d4` travels as
    `6131623263336434` followed by 16 zeros. Sending the text itself, or its
    8-byte hex decoding, is wrong.
- **`console.rp_key`**: 16 bytes as 32 lowercase hex digits. OrbisLink stores
  32 uppercase hex digits: it sends them in lowercase after checking that they
  are 32 hex digits. The TV stores the 16 decoded bytes as `rpKey`.
- **`console.rp_key_type`**: the console's `RP-KeyType`, an unsigned 32-bit
  value. PC `rp_key_type` (`uint32_t`). The TV's `rpKeyType` is an `Int`: it
  converts with `toLong().toInt()`, which keeps the 32 bits (values ≥ 2³¹
  become negative), and back with `toLong() and 0xFFFFFFFF`.
- **`account.id`**: the base64 of the 8-byte PSN account ID in
  **little-endian** order, the form both apps store (OrbisLink `account_id`,
  chiaki's base64 encoder; OrbisLinkTV `AccountId.base64`,
  `java.util.Base64`'s basic encoder). Example from the vectors: account ID
  `0x0102030405060708` → bytes `08 07 06 05 04 03 02 01` →
  `CAcGBQQDAgE=`; the big-endian bytes would give `AQIDBAUGBwg=`, another
  account. The PC sends its stored `account_id` after checking it is the
  canonical base64 of 8 bytes. It MUST NOT offer a registration whose
  `account_id` is empty (registrations made before OrbisLink recorded
  accounts). The TV stores the string as `accountId`; it equals what its
  `AccountId` parser produces, so replace-by-console-and-account works. The
  URL-safe alphabet (`-`, `_`), which both apps accept when a user types an
  ID, is not allowed on the wire.
- **`account.name`**: PC: the `label` of the `settings.json` `accounts` entry
  whose `account_id` is the registration's, cleaned and cut to 96 bytes as in
  §7; when there is no such entry, or no visible character remains, "PSN
  account". `pc_payload_names` in the vectors pins both conversions. TV:
  shown in step 2 of the confirmation (§6.1). The TV MAY keep it as the
  account's label, only inside its encrypted store (§8.4) and never in logs
  (§9); a label the user already gave the account on the TV wins.
- **`address_hint`**: PC: the `address` of the `settings.json` `consoles`
  entry whose `host_id` matches the registration's (case-insensitively), as
  stored, only when it is an IP literal that §8.2 accepts; otherwise the
  member is absent. TV: it **uses** the hint only when, read as IPv4 if it is
  IPv4-mapped, it is not one of the TV's own addresses, not IPv6 link-local (a
  hint has no zone), and lies inside an IPv4 prefix of one of the TV's LAN
  interfaces (§3.2), other than its network and broadcast addresses, or
  inside the /64 of an IPv6 address of one. Otherwise it ignores the hint and
  still accepts the payload. A used hint MAY get one discovery request, as for
  a manually added console, so the console shows without a network scan. It
  never identifies the console (the console's own discovery answer and host-id
  do) and is not a credential. `address_hints` in the vectors pins both
  verdicts.
- **`passcode`**: the Remote Play passcode the console asks for when a session
  starts. PC: present only when the user ticked "incluir o código de acesso";
  its value is the matching `consoles` entry's `remote_play_pin` if that has 4
  digits, else the account's `remote_play_pin` if that has 4 digits — the
  precedence OrbisLink uses when the console asks. An 8-digit value there is
  the pairing PIN and MUST NOT be sent; with neither value of 4 digits the
  checkbox is disabled. TV (receiver behaviour):
  - it stores a received passcode as an optional field of the registration, in
    its Keystore-encrypted store (§8.4), and uses it only to answer the
    console's login-PIN request, at most once per session, as OrbisLink does;
  - without a stored passcode, or when the console asks again in the same
    session, the TV asks the user on its on-screen keypad when the console
    requests it, sends what the user types, and does not save it.

### 8.4 What the TV stores
On "Guardar" the TV stores, in its Android-Keystore-encrypted credential
store: `hostId` ← `host_id`, `nickname` ← `console.name`, `accountId` ←
`account.id`, `isPs5` ← `ps5`, `target` ← `target`, `registKey` and `rpKey` ←
the 16 decoded bytes, `rpKeyType` ← `rp_key_type`, and `passcode` in an
optional field, only when the payload has one (§8.3), and MAY keep
`account.name` as the account's label (§8.3). It replaces an existing
registration for the same `host_id` and `account.id`, which the confirmation
said (§6.1). The TV never exports what it stores: not over this protocol, not
to backups, not to logs.

## 9. Secrets, memory and logs

- The secrets of a session are: the ephemeral private keys, `Z`, `PRK`,
  `k_pc`, `k_tv`, `sas8`, the SAS, `conf8`, `conf`, the codes the user types
  on either side, and the payload plaintext (it holds `regist_key`, `rp_key`
  and maybe `passcode`). A passcode
  typed on the TV's keypad (§8.3) is wiped the same way after it is sent. Each side
  MUST overwrite with zeros every buffer it controls that holds one of them,
  as soon as it is no longer needed and on every exit path (success, failure,
  timeout, cancel).
- Ephemeral keys and nonces are never persisted (§5.2).
- Honest limit: on the JVM, key objects (the `PrivateKey` of a generated pair,
  a `SecretKeySpec`) and `String`s (the SAS, JSON text, members a JSON parser
  returns) cannot be reliably wiped: they are immutable or opaque, the
  garbage collector may have copied them, and most providers do not implement
  `Destroyable.destroy()`. The TV keeps what it can in `ByteArray` / `CharArray`
  that it zeroes, keeps the lifetime of the rest short, and accepts that
  copies may remain in memory until reused. The same holds for `QString` and
  implicitly shared Qt containers on the PC; C++ buffers it owns are wiped with
  a call the compiler cannot remove (for example `OPENSSL_cleanse`).
- Nothing from a session goes to logs or diagnostics: no keys, nonces, SAS,
  typed codes, confirmation codes, frames, payload members (names, host-id, account ID, address
  hint, passcode included), peer addresses or ports. An app MAY log that a
  transfer happened and its outcome (saved, declined, or the ABORT reason
  name), which contains none of these.

## 10. Security considerations

### 10.1 What the SAS gives
The attacker considered here is active on the LAN: it can read, change, drop
and inject traffic (ARP spoofing, a rogue access point).

When the code the user typed matches, the PC knows that its peer derived the
same keys as the TV whose screen the user is reading, so PC_SEALED can only be
opened by that TV. A man in the middle has to run two sessions, TV↔attacker
and attacker↔PC, and is caught unless both give the same SAS. The commitment
makes that a blind guess: on the attacker↔PC leg, the attacker plays the TV
and must commit to its key and nonce (TV_COMMIT) before it sees the PC's fresh
`pc_pub` and `pc_nonce`; on the TV↔attacker leg, it plays the PC and must send
PC_HELLO before the TV reveals its fresh `tv_nonce`. On each leg a value the
attacker could neither predict nor choose enters `th` after the attacker is
bound, so it cannot steer one SAS to equal the other. It succeeds with
probability 10⁻⁶ per attempt (the reduction mod 10⁶ adds a bias below
10⁻¹³), and each failed attempt costs it the session, visibly to the user.
This relies on one session per window on the TV (§3.2) and one session per
typed code on the PC (§5.6): neither side lets an attacker run many sessions
behind the one code the user sees and types.

There is no offline guessing: the SAS is never used as a key and never
travels, and recording a session yields nothing to test guesses against,
because every key comes from the ECDH secret `Z`. (Contrast PROTOCOL.md §4.4
L1, where a 6-digit code is the HMAC key.) The three tries are an allowance
for typing errors: the SAS of a session is fixed, so they give an attacker no
further guesses. `conf` comes from the same `PRK` under another label, so it
tells nothing about the SAS or the keys.

### 10.2 A rogue sender and the confirmation code
Only the PC checks the SAS. The TV's SAS is known to whoever its counterparty
is, so a rogue sender on the TV's link that connects first sees the code
without the user (a sender off the link is refused, §3.2). Without more, it
could push a registration of its choice to the TV: one for a console it
controls, or one with useless keys that replaces the TV's working
registration for the same console and account.

The confirmation code closes this. Saving needs the `conf` of the TV's
session typed on the TV (§6.1), and the user can read a `conf` only on a PC
that verified the SAS of that same session (§6.2 step 5). The rogue must not
be able to show its `conf` some other way, so no text it controls is on
screen next to a code prompt:
- the payload names are shown only in step 2 of the TV dialog, after the
  code matched; step 1 shows the TV's own text and `pc_name`, which is sent
  in PC_HELLO before the `conf` it could carry exists, and cannot contain
  digits (§7);
- the PC shows no `tv_name` before the SAS matched (§3.3, §6.2), so a rogue
  TV cannot pass the user the `conf` of another session it runs with the
  real TV, and `tv_name` cannot contain digits either. A rogue sender knows
its own `conf` but has no way to show it to the user; the user's PC is either
refused (the window takes one connection) or in a session of its own whose SAS
cannot match, so it shows no `conf`. The user then has no valid code to type,
and a guess saves with probability 10⁻⁴ per try, at most three tries per
session (about 3 × 10⁻⁴), each session needing a window the user opened. The
user also sees that something is wrong: the TV asks for a code that no PC
shows.

What remains:
- The announced names in the PC's list are unauthenticated and visible
  before any check. Without digits they can still spell a code in words; the
  list leads with addresses, and the PC tells the user to type only the code
  it shows after "Confirme em".
- The user's PC cannot always tell why the TV refused it (§6.2): "TV ocupada"
  is one possibility among others, not a reliable alarm.
- The confirmation shows the console, account and PC names, with Cancel
  focused, and when the registration would replace an existing one it MUST
  say so, with the stored registration's name (§6.1).
- A rogue sender can still take the window: denial of service (§10.4).
- Confidentiality holds in the direction that matters: the PC never sends
  secrets to a TV it has not verified.

### 10.3 Other properties
- The registration is shared, not copied into a new identity: the console
  sees the TV as the device the PC registered. Removing that device on the
  console cuts the PC and the TV alike.
- There are no long-term keys. Both key pairs are ephemeral, and once each
  side has wiped its private key and `Z` (§9), a later compromise of either
  device does not expose a recorded session. There is no forward-secrecy
  concern beyond that.
- A PC_SEALED cannot be replayed into another session: `th`, and so every key,
  differ. Frame types are direction-specific, so a reflected frame is
  rejected.
- PC_SEALED is always 2064 bytes (§8.1), so its length tells nothing about
  the payload: not the length of the names, not whether `passcode` or
  `address_hint` is present.

### 10.4 Network
- Announcements are unauthenticated. A spoofed announcement can only add a
  misleading entry to the PC's list; picking it leads to a code that does not
  match. A flood of them is a nuisance, not a breach.
- **LAN only.** The TV takes a connection only when it arrives on a LAN
  interface from a source on-link on that interface (§3.2): an IPv4 address
  in its prefix, an IPv6 link-local address, or an IPv6 address in the /64 of
  one of its addresses, and not one of the TV's own addresses. A connection
  from anywhere else (another subnet, the internet over a global IPv6 address,
  a VPN tunnel, even with a LAN source address, loopback or another app on the
  TV) is closed unanswered and does not use up the window, so an off-link host can neither push a registration nor
  block the real PC. The check relies on the source address of an
  established TCP connection, which a host off the link cannot fake without
  being on the path to receive the TV's replies; an attacker on that path is
  the one §10.1 already considers. A TV whose interface has a very wide
  prefix (a misconfigured network) widens "on-link" accordingly.
- Names travel in clear: `tv_name` in announcements and TV_COMMIT, `pc_name`
  in PC_HELLO. Anyone on the LAN can read them, which is why their defaults
  are neutral and the user chooses them (§7).
- Anyone on the link can take the window's only connection, and anyone who
  can inject into the TCP stream can send ABORT or reset it. Both are denial
  of service: the user sees the failure, and nothing is stored or sent.
- Routers that filter broadcasts, or that isolate wireless clients, stop the
  announcements; the user then types the address the TV shows (§3.4). Where
  client isolation also blocks unicast between devices, the transfer cannot
  work on that network.

## 11. Test vectors

`protocol/testvectors/transfer-v1.json` is normative like this document. Its
`conventions` member says how each field is computed and how a negative vector
is replayed. It has:
- `success`: `ps5-without-passcode` (every intermediate value in hex: each
  frame, `commit`, `th`, `Z`, `PRK`, `k_pc`, `k_tv`, `sas8`, the SAS, `conf8`,
  `conf`, the aads, PC_SEALED and TV_RESULT, plus the wrong values of common
  mistakes; the SAS is typed with a space), `ps4-with-passcode` (non-ASCII
  names, the `passcode` member), `unknown-members-declined` (ignored members,
  no `address_hint`, Cancelar in step 2, TV_RESULT `0x02`),
  `wrong-confirm-code-declined` (a wrong and a malformed SAS entry before the
  match; three wrong confirmation codes and a malformed one, TV_RESULT `0x02`)
  and `sas-leading-zeros`. Each gives the codes typed on both sides and their
  verdicts, the button picked in step 2 of the TV dialog (`tv_step2`), and the
  payload with its padding length;
- `negative`: frames a receiver must reject, each with the frame index where
  it fails, the ABORT reason it sends (or `peer_aborted` / `abort_malformed`,
  when it closes and sends nothing) and both public keys: wrong version,
  truncated header and body, names with control, bidi, invisible-only or
  invalid UTF-8 bytes, digits in `tv_name` and `pc_name`, frames out of order, a frame over 4096 bytes, a
  commitment mismatch, invalid public keys (identity encoding, `(0, 0)`, `x`
  not reduced mod `p`, a point off the curve), tampered ciphertext and tag, a
  wrong aad (the `th` of another session), an unpadded PC_SEALED, received
  ABORTs (valid, with an unknown reason, malformed), three wrong codes with
  malformed entries between them, and payloads that break §8.2;
- `source_addresses`: TV interfaces and, for each example source and local
  address, whether the TV accepts the connection (§3.2); the table in §3.2
  lists the same cases, and `--check` fails if they differ;
- `payloads` (plaintexts accepted or rejected, §8.1–§8.2), `address_hints`
  (§8.2–§8.3), `names` (§7), `pc_payload_names` (§8.3), `announcements`
  (§3.3) and `codes` (§5.6);
- `announcement` and `account_id_example`.

The fixed keys and nonces exist only to make the vectors reproducible; real
sessions MUST use fresh random ones (§5.2). Each negative payload vector has
its own session (its own `pc_nonce`), so no key in the file seals two
plaintexts.

`sas-leading-zeros` was found by a deterministic search: with vector 1's keys,
names and `pc_nonce`, `tv_nonce` is the first 28 bytes of vector 1's
`tv_nonce` followed by a 4-byte big-endian counter, and the counter counts up
from 0 until the SAS is below 1000. Counter 1578 gives `sas8` whose value mod
10⁶ is 864, so the SAS is `000864`.

`protocol/testvectors/gen_transfer_v1.py` is the reference implementation (a
TV and a PC, using the Python `cryptography` package) and the generator. It
runs both sides against each other for the success vectors, and replays every
negative vector from its JSON form through the reference receiver, which must
fail at that frame with that reason. It runs on Python 3.12 (Unicode 15.0) and
later and gives the same bytes. `gen_transfer_v1.py --check` regenerates
every value and fails unless the file is bit-exact; CI runs it. App
implementations SHOULD run every vector in their unit tests: the success
vectors with their random source fixed to the given keys and nonces, the
negative vectors by feeding `frames_in` to their receiver, and the other
sections through the matching parser.
