#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reference of the protocol v2 DRAFT (docs/PROTOCOL_V2_DRAFT.md) and generator of its
test vectors, v2-draft.json: X25519 (RFC 7748), ChaCha20-Poly1305 (RFC 8439),
HKDF-SHA256 (RFC 5869) and the v2 pairing, login and record computations, in
Python's standard library only.

FOR INDEPENDENT REVIEW. NO RUNTIME USES THIS YET. Written for readability, not speed,
and NOT constant-time: never use it to protect real traffic.

Usage:
  gen_v2_draft.py           write v2-draft.json next to this script
  gen_v2_draft.py --check   exit 1 unless the RFC vectors pass, v2-draft.json is
                            bit-exact, and (when the `cryptography` package is
                            installed) every X25519, HKDF and AEAD result agrees
                            with it as a second, independent implementation
"""
import hashlib
import hmac
import json
import pathlib
import struct
import sys

# ---------------------------------------------------------------- X25519 (RFC 7748, section 5)

P = 2**255 - 19
A24 = 121665


def _decode_u(u: bytes) -> int:
    b = bytearray(u)
    b[31] &= 127  # the top bit is ignored
    return int.from_bytes(b, "little")


def _decode_scalar(k: bytes) -> int:
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def x25519(k: bytes, u: bytes) -> bytes:
    """The Montgomery ladder of RFC 7748 section 5."""
    assert len(k) == 32 and len(u) == 32
    x1, k_int = _decode_u(u), _decode_scalar(k)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        bit = (k_int >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def x25519_public(k: bytes) -> bytes:
    return x25519(k, (9).to_bytes(32, "little"))


# ---------------------------------------------------------------- ChaCha20-Poly1305 (RFC 8439)

def _rotl(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    state += list(struct.unpack("<8L", key)) + [counter] + list(struct.unpack("<3L", nonce))
    w = list(state)
    for _ in range(10):
        _quarter(w, 0, 4, 8, 12); _quarter(w, 1, 5, 9, 13); _quarter(w, 2, 6, 10, 14); _quarter(w, 3, 7, 11, 15)
        _quarter(w, 0, 5, 10, 15); _quarter(w, 1, 6, 11, 12); _quarter(w, 2, 7, 8, 13); _quarter(w, 3, 4, 9, 14)
    return struct.pack("<16L", *[(w[i] + state[i]) & 0xFFFFFFFF for i in range(16)])


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 64):
        block = chacha20_block(key, counter + i // 64, nonce)
        out += bytes(x ^ y for x, y in zip(data[i:i + 64], block))
    return bytes(out)


def poly1305(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p, acc = (1 << 130) - 5, 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i:i + 16] + b"\x01", "little")
        acc = (acc + n) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(b: bytes) -> bytes:
    return b"\x00" * (-len(b) % 16)


def aead_seal(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    """RFC 8439 section 2.8: ciphertext followed by the 16-byte tag."""
    otk = chacha20_block(key, 0, nonce)[:32]
    ct = chacha20_xor(key, 1, nonce, plaintext)
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return ct + poly1305(otk, mac_data)


def aead_open(key: bytes, nonce: bytes, aad: bytes, sealed: bytes):
    if len(sealed) < 16:
        return None
    ct, tag = sealed[:-16], sealed[-16:]
    otk = chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    if not hmac.compare_digest(poly1305(otk, mac_data), tag):
        return None
    return chacha20_xor(key, 1, nonce, ct)


# ---------------------------------------------------------------- HKDF-SHA256 (RFC 5869)

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


# ---------------------------------------------------------------- protocol v2 draft (PROTOCOL_V2_DRAFT.md)

def lp(b) -> bytes:
    """Length-prefixed field of a transcript: 4-byte big-endian length, then the bytes."""
    if isinstance(b, str):
        b = b.encode("utf-8")
    return struct.pack(">I", len(b)) + b


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def mac(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"  # Crockford base32: no I, L, O, U
CODE_LENGTH = 12  # 60 bits


def code_from_bits(b: bytes) -> str:
    """The pairing code from 60 random bits (the first 60 bits of b, big-endian)."""
    v = int.from_bytes(b[:8], "big") >> 4
    return "".join(CODE_ALPHABET[(v >> (5 * (CODE_LENGTH - 1 - i))) & 31] for i in range(CODE_LENGTH))


def code_display(code: str) -> str:
    return "-".join(code[i:i + 4] for i in range(0, CODE_LENGTH, 4))


def code_normalize(typed: str):
    """What the user typed -> the canonical 12 symbols, or None (the client then sends nothing)."""
    s = typed.upper().replace("-", "").replace(" ", "").replace("O", "0").replace("I", "1").replace("L", "1")
    if len(s) != CODE_LENGTH or any(ch not in CODE_ALPHABET for ch in s):
        return None
    return s


def dh(private: bytes, peer_public: bytes):
    """X25519, or None for the all-zero result of a low-order peer key (the peer must abort)."""
    shared = x25519(private, peer_public)
    return None if shared == bytes(32) else shared


def pair_transcript(pairing_id: str, client_name: str, client_kind: str, scopes: list,
                    client_public: bytes, server_public: bytes) -> bytes:
    return sha256(b"NOVA-v2 pair" + lp(pairing_id) + lp(client_name) + lp(client_kind) +
                  lp(",".join(scopes)) + lp(client_public) + lp(server_public))


def pair_keys(transcript: bytes, shared: bytes):
    okm = hkdf_expand(hkdf_extract(transcript, shared), b"NOVA-v2 pair keys", 64)
    return okm[:32], okm[32:]  # client-to-server, server-to-client


def pair_client_proof(k_c2s: bytes, transcript: bytes, code: str) -> bytes:
    return mac(k_c2s, b"NOVA-v2 client confirm" + transcript + code.encode("ascii"))


def pair_server_proof(k_s2c: bytes, transcript: bytes, code: str) -> bytes:
    return mac(k_s2c, b"NOVA-v2 server confirm" + transcript + code.encode("ascii"))


def pair_seal(k_s2c: bytes, transcript: bytes, credentials: bytes) -> bytes:
    return aead_seal(k_s2c, bytes(12), b"NOVA-v2 device" + transcript, credentials)


def login_transcript(device_id: str, client_public: bytes, server_public: bytes) -> bytes:
    return sha256(b"NOVA-v2 login" + lp(device_id) + lp(client_public) + lp(server_public))


def login_keys(device_secret: bytes, shared: bytes, transcript: bytes):
    okm = hkdf_expand(hkdf_extract(device_secret, shared), b"NOVA-v2 session" + transcript, 96)
    return okm[:32], okm[32:64], okm[64:]  # client-to-server, server-to-client, confirm


def login_server_proof(k_confirm: bytes, transcript: bytes) -> bytes:
    return mac(k_confirm, b"NOVA-v2 server login" + transcript)


def login_client_proof(k_confirm: bytes, transcript: bytes) -> bytes:
    return mac(k_confirm, b"NOVA-v2 client login" + transcript)


def record_nonce(counter: int) -> bytes:
    return b"\x00" * 4 + struct.pack(">Q", counter)


def record_seal(key: bytes, counter: int, plaintext: bytes) -> bytes:
    """One WebSocket binary message: 8-byte big-endian counter, then ciphertext and tag."""
    head = struct.pack(">Q", counter)
    return head + aead_seal(key, record_nonce(counter), b"NOVA-v2 record" + head, plaintext)


def record_open(key: bytes, expected_counter: int, message: bytes):
    if len(message) < 8 + 16 or struct.unpack(">Q", message[:8])[0] != expected_counter:
        return None
    return aead_open(key, record_nonce(expected_counter), b"NOVA-v2 record" + message[:8], message[8:])


# ---------------------------------------------------------------- test vectors

def _fixed(label: str) -> bytes:
    """Deterministic test inputs; real peers use a secure random source (PROTOCOL.md 4.5)."""
    return sha256(b"NOVA-v2 draft test vector: " + label.encode("ascii"))


def _compact(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# Published values: RFC 7748 5.2 (first vector) and 6.1, RFC 8439 2.8.2 (tag), RFC 5869 A.1.
RFC = {
    "x25519_rfc7748_5_2": {
        "scalar": "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        "u": "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        "output": "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
    },
    "x25519_rfc7748_6_1": {
        "alice_private": "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        "alice_public": "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        "bob_private": "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        "bob_public": "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
        "shared": "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
    },
    "chacha20_poly1305_rfc8439_2_8_2": {
        "key": "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        "nonce": "070000004041424344454647",
        "aad": "50515253c0c1c2c3c4c5c6c7",
        "plaintext": ("Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
                      "for the future, sunscreen would be it.").encode("ascii").hex(),
        "tag": "1ae10b594f09e26a7e902ecbd0600691",
    },
    "hkdf_sha256_rfc5869_a_1": {
        "ikm": "0b" * 22,
        "salt": "000102030405060708090a0b0c",
        "info": "f0f1f2f3f4f5f6f7f8f9",
        "prk": "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        "okm": "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    },
}


def check_rfc() -> list:
    h = bytes.fromhex
    bad = []
    v = RFC["x25519_rfc7748_5_2"]
    if x25519(h(v["scalar"]), h(v["u"])).hex() != v["output"]:
        bad.append("x25519 RFC 7748 5.2")
    v = RFC["x25519_rfc7748_6_1"]
    a, b = h(v["alice_private"]), h(v["bob_private"])
    if (x25519_public(a).hex(), x25519_public(b).hex(), x25519(a, h(v["bob_public"])).hex(),
            x25519(b, h(v["alice_public"])).hex()) != (v["alice_public"], v["bob_public"], v["shared"], v["shared"]):
        bad.append("x25519 RFC 7748 6.1")
    v = RFC["chacha20_poly1305_rfc8439_2_8_2"]
    sealed = aead_seal(h(v["key"]), h(v["nonce"]), h(v["aad"]), h(v["plaintext"]))
    if sealed[-16:].hex() != v["tag"] or aead_open(h(v["key"]), h(v["nonce"]), h(v["aad"]), sealed) != h(v["plaintext"]):
        bad.append("ChaCha20-Poly1305 RFC 8439 2.8.2")
    v = RFC["hkdf_sha256_rfc5869_a_1"]
    prk = hkdf_extract(h(v["salt"]), h(v["ikm"]))
    if prk.hex() != v["prk"] or hkdf_expand(prk, h(v["info"]), 42).hex() != v["okm"]:
        bad.append("HKDF-SHA256 RFC 5869 A.1")
    return bad


def build() -> dict:
    # Pairing: the client and the console each run their side; generation asserts they agree.
    pairing_id, client_name, client_kind = "test-pairing-0001", "Living room TV", "tv"
    scopes = ["READ_SYSTEM", "READ_LIBRARY", "READ_TELEMETRY"]
    a, b = _fixed("pairing client private"), _fixed("pairing server private")
    A, B = x25519_public(a), x25519_public(b)
    code = code_from_bits(_fixed("pairing code"))
    t_client = pair_transcript(pairing_id, client_name, client_kind, scopes, A, B)
    s_client, s_server = dh(a, B), dh(b, A)
    assert s_client == s_server
    k_c2s, k_s2c = pair_keys(t_client, s_client)
    device_id, device_secret = "test-device-0001", _fixed("device secret")
    credentials = _compact({"device_id": device_id, "device_secret": device_secret.hex(), "granted_scopes": scopes})
    sealed = pair_seal(k_s2c, t_client, credentials)
    assert aead_open(k_s2c, bytes(12), b"NOVA-v2 device" + t_client, sealed) == credentials
    wrong = code[:-1] + ("0" if code[-1] != "0" else "1")
    assert pair_client_proof(k_c2s, t_client, wrong) != pair_client_proof(k_c2s, t_client, code)
    typed = [code_display(code), code_display(code).lower(), "o1iL-0000-zzzz",  # O, I and L read as 0, 1 and 1
             code[:4] + " " + code[4:8] + " " + code[8:], code[:-1], code + "0", code[:-1] + "U"]
    pairing = {
        "pairing_id": pairing_id, "client_name": client_name, "client_kind": client_kind,
        "requested_scopes": scopes,
        "client_private": a.hex(), "client_public": A.hex(),
        "server_private": b.hex(), "server_public": B.hex(),
        "code_bits": _fixed("pairing code")[:8].hex(), "code": code, "code_display": code_display(code),
        "typed": [{"typed": t, "canonical": code_normalize(t)} for t in typed],
        "transcript": t_client.hex(), "shared": s_client.hex(),
        "k_c2s": k_c2s.hex(), "k_s2c": k_s2c.hex(),
        "client_proof": pair_client_proof(k_c2s, t_client, code).hex(),
        "server_proof": pair_server_proof(k_s2c, t_client, code).hex(),
        "credentials": credentials.decode("utf-8"),
        "sealed": sealed.hex(),
        "wrong_code": wrong,
        "wrong_code_client_proof": pair_client_proof(k_c2s, t_client, wrong).hex(),
    }
    # A peer key of low order gives the all-zero X25519 result: the receiver aborts.
    low_order = [bytes(32), (1).to_bytes(32, "little")]
    rejected_keys = [{"peer_public": p.hex(), "x25519": x25519(a, p).hex(), "accepted": dh(a, p) is not None}
                     for p in low_order]

    # Login on a new connection, with the credentials from the pairing.
    la, lb = _fixed("login client private"), _fixed("login server private")
    LA, LB = x25519_public(la), x25519_public(lb)
    t_login = login_transcript(device_id, LA, LB)
    shared = dh(la, LB)
    assert shared == dh(lb, LA)
    c2s, s2c, k_confirm = login_keys(device_secret, shared, t_login)
    login = {
        "device_id": device_id, "device_secret": device_secret.hex(),
        "client_private": la.hex(), "client_public": LA.hex(),
        "server_private": lb.hex(), "server_public": LB.hex(),
        "transcript": t_login.hex(), "shared": shared.hex(),
        "k_c2s": c2s.hex(), "k_s2c": s2c.hex(), "k_confirm": k_confirm.hex(),
        "server_proof": login_server_proof(k_confirm, t_login).hex(),
        "client_proof": login_client_proof(k_confirm, t_login).hex(),
    }

    # Records with the login keys: the login result first, then ordinary v1 messages without seq and mac.
    plain = [
        ("s2c", 0, {"id": None, "result": {"session_expires_in_ms": 3600000, "granted_scopes": scopes}}),
        ("c2s", 0, {"id": 1, "method": "system.getInfo", "params": {}}),
        ("s2c", 1, {"id": 1, "result": {"bridge_version": "0.0.0-test"}}),
        ("c2s", 1, {"id": 2, "method": "system.getHealth", "params": {}}),
    ]
    records = []
    for direction, counter, obj in plain:
        key = c2s if direction == "c2s" else s2c
        text = _compact(obj)
        msg = record_seal(key, counter, text)
        assert record_open(key, counter, msg) == text
        records.append({"direction": direction, "counter": counter, "plaintext": text.decode("utf-8"),
                        "message": msg.hex()})
    m0 = bytes.fromhex(records[1]["message"])  # c2s counter 0

    def flip(b: bytes, i: int) -> bytes:
        return b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]

    bad = [
        ("replayed", "c2s", 1, m0),
        ("counter changed", "c2s", 0, flip(m0, 7)),
        ("ciphertext bit", "c2s", 0, flip(m0, 8)),
        ("tag bit", "c2s", 0, flip(m0, len(m0) - 1)),
        ("other direction's key", "s2c", 0, m0),
        ("truncated", "c2s", 0, m0[:23]),
    ]
    rejected = []
    for name, direction, expected, msg in bad:
        key = c2s if direction == "c2s" else s2c
        assert record_open(key, expected, msg) is None
        rejected.append({"name": name, "key": "k_" + direction, "expected_counter": expected, "message": msg.hex()})

    return {
        "name": "nova-v2-draft",
        "status": "DRAFT FOR INDEPENDENT REVIEW. No runtime uses it yet; values may change.",
        "spec": "docs/PROTOCOL_V2_DRAFT.md",
        "generator": "protocol/testvectors/gen_v2_draft.py",
        "conventions": [
            "Every binary value is lowercase hex. Strings are UTF-8.",
            "lp(x) = 4-byte big-endian length of x, then x. Transcripts are SHA-256 over the fields shown in the spec.",
            "The private keys, the code bits and the device secret are fixed test inputs; real peers draw them from a secure random source.",
        ],
        "rfc": RFC,
        "pairing": pairing,
        "low_order_peer_keys": rejected_keys,
        "login": login,
        "records": records,
        "rejected_records": rejected,
    }


def cross_check(doc: dict) -> int:
    """Recompute every X25519, HKDF and AEAD result with the `cryptography` package; returns the count."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    h = bytes.fromhex
    n = 0

    def x(priv, pub):
        return X25519PrivateKey.from_private_bytes(h(priv)).exchange(X25519PublicKey.from_public_bytes(h(pub))).hex()

    def pub(priv):
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        return X25519PrivateKey.from_private_bytes(h(priv)).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    def hkdf(salt, ikm, info, length):
        return HKDF(hashes.SHA256(), length, salt, info).derive(ikm)

    v = doc["rfc"]["chacha20_poly1305_rfc8439_2_8_2"]
    assert ChaCha20Poly1305(h(v["key"])).encrypt(h(v["nonce"]), h(v["plaintext"]), h(v["aad"]))[-16:].hex() == v["tag"]
    n += 1
    for part in ("pairing", "login"):
        p = doc[part]
        assert pub(p["client_private"]) == p["client_public"] and pub(p["server_private"]) == p["server_public"]
        assert x(p["client_private"], p["server_public"]) == p["shared"] == x(p["server_private"], p["client_public"])
        n += 4
    p = doc["pairing"]
    okm = hkdf(h(p["transcript"]), h(p["shared"]), b"NOVA-v2 pair keys", 64)
    assert okm.hex() == p["k_c2s"] + p["k_s2c"]
    t = h(p["transcript"])
    assert ChaCha20Poly1305(h(p["k_s2c"])).decrypt(bytes(12), h(p["sealed"]), b"NOVA-v2 device" + t) == \
        p["credentials"].encode("utf-8")
    n += 2
    lg = doc["login"]
    okm = hkdf(h(lg["device_secret"]), h(lg["shared"]), b"NOVA-v2 session" + h(lg["transcript"]), 96)
    assert okm.hex() == lg["k_c2s"] + lg["k_s2c"] + lg["k_confirm"]
    n += 1
    for r in doc["records"]:
        m = h(r["message"])
        key = h(lg["k_" + r["direction"]])
        assert ChaCha20Poly1305(key).decrypt(record_nonce(r["counter"]), m[8:], b"NOVA-v2 record" + m[:8]) == \
            r["plaintext"].encode("utf-8")
        n += 1
    return n


def main() -> int:
    out = pathlib.Path(__file__).with_name("v2-draft.json")
    bad = check_rfc()
    for name in bad:
        print(f"FAIL {name}")
    if bad:
        return 1
    text = json.dumps(build(), indent=1, ensure_ascii=False) + "\n"
    if sys.argv[1:] != ["--check"]:
        out.write_text(text, encoding="utf-8")
        print(f"wrote {out.name}")
        return 0
    if out.read_text(encoding="utf-8") != text:
        print(f"FAIL {out.name} differs from what the generator computes")
        return 1
    try:
        import cryptography  # noqa: F401
    except ImportError:
        print("RFC vectors pass; v2-draft.json is bit-exact; cross-check skipped (no `cryptography` package)")
        return 0
    n = cross_check(json.loads(text))
    print(f"RFC vectors pass; v2-draft.json is bit-exact; {n} results agree with the `cryptography` package")
    return 0


if __name__ == "__main__":
    sys.exit(main())
