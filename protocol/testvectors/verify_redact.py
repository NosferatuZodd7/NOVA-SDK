#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Checks redact-v1.json (draft 1.2 discovery evidence redaction, PROTOCOL.md 10.5)
with Python's standard library only, independently of NOVA-SDK.

Usage: verify_redact.py <redact-v1.json>
"""
import json
import re
import sys

# PROTOCOL.md 10.5, in this order; ASCII classes only.
RULES = [
    (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+", "<account>"),
    (r"\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b", "<mac>"),
    (r"\b[0-9]{1,3}(?:\.[0-9]{1,3}){3}\b", "<ipv4>"),
    (r"\b[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){7}\b", "<ipv6>"),
    (r"(?:[0-9A-Fa-f]{1,4})?(?::[0-9A-Fa-f]{1,4})*::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?", "<ipv6>"),
    (r"(^|[ =:(\"'])/[^ \"')]*", r"\1<path>"),
    (r"\b[0-9A-Fa-f]{16,}\b", "<hex>"),
    (r"\b(?=[A-Za-z0-9]*[0-9])(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{10,}\b", "<id>"),
]


def display_safe(s: str) -> str:
    """PROTOCOL.md 4.2: C0/C1 controls, DEL and bidirectional formatting characters removed."""
    def drop(ch: str) -> bool:
        cp = ord(ch)
        return (cp < 0x20 or 0x7F <= cp <= 0x9F or cp in (0x061C, 0x200E, 0x200F)
                or 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069)
    return "".join(ch for ch in s if not drop(ch))


def redact(raw: bytes, max_input: int, max_out: int):
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(s) > max_input:
        return None
    s = display_safe(s)
    for pattern, tag in RULES:
        s = re.sub(pattern, tag, s, flags=re.ASCII)
    return s[:max_out]


def main() -> int:
    doc = json.load(open(sys.argv[1], encoding="utf-8"))
    bad = []
    for c in doc["cases"]:
        raw = bytes.fromhex(c["raw_hex"]) if "raw_hex" in c else c["raw"].encode("utf-8")
        if redact(raw, doc["max_input_code_points"], doc["max_output_code_points"]) != c["redacted"]:
            bad.append(c["name"])
    for name in bad:
        print(f"FAIL {name}")
    print(f"{len(doc['cases']) - len(bad)}/{len(doc['cases'])} redaction cases agree")
    return 1 if bad or not doc["cases"] else 0


if __name__ == "__main__":
    sys.exit(main())
