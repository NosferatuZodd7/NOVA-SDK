#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Checks crypto-v1.json with Python's standard library only (an implementation
independent of NOVA-SDK) and, when PROTOCOL.md is given, that its Appendix A
agrees with the file.

Usage: verify.py <crypto-v1.json> [<PROTOCOL.md>]
"""
import hashlib
import hmac
import json
import pathlib
import re
import sys

HEX64 = re.compile(r"[0-9a-f]{64}")
# PROTOCOL.md 4.3: the text ends with "mac":"<64 lowercase hex>"} and nothing follows.
MAC_SUFFIX = re.compile(r'"mac":"([0-9a-f]{64})"\}\Z')


def hmac_hex(key: bytes, msg: str) -> str:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).hexdigest()


def receiver_accepts(session_key: bytes, wire: str) -> bool:
    """The receiver algorithm of PROTOCOL.md 4.3."""
    m = MAC_SUFFIX.search(wire)
    if not m:
        return False
    try:
        top = json.loads(wire)
    except ValueError:
        return False
    if not isinstance(top, dict) or top.get("mac") != m.group(1):
        return False
    signed = wire[: m.start(1)] + wire[m.end(1):]
    return hmac.compare_digest(hmac_hex(session_key, signed), m.group(1))


def check(vectors: dict) -> list:
    errors = []

    def expect(case: dict, what: str, got, want):
        if got != want:
            errors.append(f"{case['name']}: {what}: expected {want!r}, computed {got!r}")

    for c in vectors["pairing_proof"]:
        expect(c, "message", f"nova-pair|{c['pairing_id']}|{c['client_nonce']}", c["message"])
        expect(c, "proof", hmac_hex(c["code"].encode("ascii"), c["message"]), c["proof"])
    for c in vectors["login"] + vectors["request_mac"]:
        key = bytes.fromhex(c["device_secret"])
        expect(c, "session_key",
               hmac_hex(key, f"nova-session|{c['server_nonce']}|{c['client_nonce']}"), c["session_key"])
    for c in vectors["login"]:
        key = bytes.fromhex(c["device_secret"])
        expect(c, "proof_message", f"nova-login|{c['server_nonce']}|{c['client_nonce']}", c["proof_message"])
        expect(c, "session_key_message", f"nova-session|{c['server_nonce']}|{c['client_nonce']}",
               c["session_key_message"])
        expect(c, "proof", hmac_hex(key, c["proof_message"]), c["proof"])
        wrong = hmac_hex(c["device_secret"].encode("ascii"), c["proof_message"])
        expect(c, "wrong_proof_if_key_is_ascii_hex", wrong, c["wrong_proof_if_key_is_ascii_hex"])
        expect(c, "wrong proof differs from proof", wrong != c["proof"], True)
    for c in vectors["request_mac"]:
        sk = bytes.fromhex(c["session_key"])
        if c["valid"]:
            expect(c, "mac_input ends with \"mac\":\"\"}", c["mac_input"].endswith('"mac":""}'), True)
            expect(c, "mac", hmac_hex(sk, c["mac_input"]), c["mac"])
            expect(c, "wire", c["mac_input"][:-2] + c["mac"] + '"}', c["wire"])
        expect(c, "receiver verdict", receiver_accepts(sk, c["wire"]), c["valid"])
    return errors


def check_appendix(vectors: dict, raw: str, protocol_md: str) -> list:
    m = re.search(r"^## Appendix A\..*?(?=^## )", protocol_md, re.S | re.M)
    if not m:
        return ["PROTOCOL.md has no Appendix A"]
    appendix, errors = m.group(0), []
    keys = ("code", "pairing_id", "client_nonce", "server_nonce", "device_secret", "proof", "session_key",
            "wrong_proof_if_key_is_ascii_hex", "wire")
    for section in ("pairing_proof", "login", "request_mac"):
        for c in vectors[section]:
            if c.get("appendix_a"):
                errors += [f"Appendix A lacks {section} {c['name']} {k}" for k in keys if k in c and c[k] not in appendix]
    errors += [f"Appendix A value {h} is not in the vectors file" for h in HEX64.findall(appendix) if h not in raw]
    return errors


def main() -> int:
    path = pathlib.Path(sys.argv[1])
    raw = path.read_text(encoding="utf-8")
    vectors = json.loads(raw)
    errors = check(vectors)
    if len(sys.argv) > 2:
        errors += check_appendix(vectors, raw, pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
    for e in errors:
        print("FAIL", e)
    n = sum(len(vectors[s]) for s in ("pairing_proof", "login", "request_mac"))
    print(f"{n} cases, {len(errors)} failures")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
