#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Checks notice-v1.json (draft 1.2 console.notify text, PROTOCOL.md 10.3)
with Python's standard library only, independently of NOVA-SDK.

Usage: verify_notice.py <notice-v1.json>
"""
import json
import sys


def display_safe(s: str) -> str:
    """PROTOCOL.md 4.2: C0/C1 controls, DEL and bidirectional formatting characters removed."""
    def drop(ch: str) -> bool:
        cp = ord(ch)
        return (cp < 0x20 or 0x7F <= cp <= 0x9F or cp in (0x061C, 0x200E, 0x200F)
                or 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069)
    return "".join(ch for ch in s if not drop(ch))


def shown(name: str, text: str, limit: int):
    if len(text) > limit:
        return None
    t = display_safe(text).strip(" ")
    return f"NOVA ({display_safe(name)}): {t}" if t else None


def main() -> int:
    doc = json.load(open(sys.argv[1], encoding="utf-8"))
    limit = doc["max_text_code_points"]
    bad = [c["name"] for c in doc["cases"] if shown(c["client_name"], c["text"], limit) != c["shown"]]
    for name in bad:
        print(f"FAIL {name}")
    print(f"{len(doc['cases']) - len(bad)}/{len(doc['cases'])} notice cases agree")
    return 1 if bad or not doc["cases"] else 0


if __name__ == "__main__":
    sys.exit(main())
