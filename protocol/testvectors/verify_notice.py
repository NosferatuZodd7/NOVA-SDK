#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Checks notice-v1.json (draft 1.2 console.notify text, PROTOCOL.md 10.3)
with Python's standard library only, independently of NOVA-SDK.

Usage: verify_notice.py <notice-v1.json>
"""
import json
import re
import runpy
import sys
from pathlib import Path

# Redaction v1 (PROTOCOL.md 10.5) as verify_redact.py has it.
RULES = runpy.run_path(str(Path(__file__).with_name("verify_redact.py")))["RULES"]


def display_safe(s: str) -> str:
    """PROTOCOL.md 4.2: C0/C1 controls, DEL and bidirectional formatting characters removed."""
    def drop(ch: str) -> bool:
        cp = ord(ch)
        return (cp < 0x20 or 0x7F <= cp <= 0x9F or cp in (0x061C, 0x200E, 0x200F)
                or 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069)
    return "".join(ch for ch in s if not drop(ch))


def looks_private(t: str) -> bool:
    """Redaction v1 would change it, or it has a run of exactly six ASCII digits (a pairing code)."""
    return (any(re.search(pattern, t, re.ASCII) for pattern, _ in RULES)
            or re.search(r"(?<![0-9])[0-9]{6}(?![0-9])", t) is not None)


def shown(name: str, text: str, limit: int):
    if len(text) > limit:
        return None
    t = display_safe(text).strip(" ")
    if not t or looks_private(t):
        return None
    n = display_safe(name)
    return f"NOVA ({n}): {t}" if n.strip(" ") and not looks_private(n) else f"NOVA: {t}"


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
