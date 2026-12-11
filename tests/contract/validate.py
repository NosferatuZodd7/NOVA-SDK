#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Validates recorded wire messages (JSON lines) against protocol/schemas.

Usage: validate.py <schemas-dir> <messages.jsonl>
Exit 77 (ctest "skipped") when the `jsonschema` package is not installed.
"""
import json
import pathlib
import sys

try:
    import jsonschema
    from referencing import Registry, Resource
except ImportError:
    print("jsonschema/referencing not installed: pip install jsonschema", file=sys.stderr)
    sys.exit(77)


def main() -> int:
    schema_dir = pathlib.Path(sys.argv[1])
    resources, by_name = [], {}
    for path in sorted(schema_dir.glob("*.schema.json")):
        schema = json.loads(path.read_text())
        jsonschema.Draft202012Validator.check_schema(schema)
        resources.append((schema["$id"], Resource.from_contents(schema)))
        by_name[path.name[: -len(".schema.json")]] = schema
    registry = Registry().with_resources(resources)

    counts, failures = {}, 0
    for lineno, line in enumerate(pathlib.Path(sys.argv[2]).read_text().splitlines(), 1):
        entry = json.loads(line)
        name = entry["schema"]
        validator = jsonschema.Draft202012Validator(by_name[name], registry=registry)
        errors = list(validator.iter_errors(entry["message"]))
        counts[name] = counts.get(name, 0) + 1
        for err in errors:
            failures += 1
            print(f"line {lineno} ({name}): {err.message} at {list(err.absolute_path)}", file=sys.stderr)

    # Negative samples: each must be rejected, proving the schemas are not vacuous.
    bad = [
        ("request", {"protocol": "nova.bridge", "version": "1.0", "id": "x", "method": "a.b", "mac": "0" * 64}),
        ("request", {"protocol": "nova.bridge", "version": "2.0", "id": "x", "method": "a.b"}),
        ("response", {"protocol": "nova.bridge", "version": "1.0", "id": "x", "status": "success"}),
        ("response", {"protocol": "nova.bridge", "version": "1.0", "id": "x", "status": "error",
                      "error": {"code": "INTERNAL", "message": "m"}}),
        ("handshake", {"protocol": "nova.bridge", "version": "1.0", "type": "event", "event": "hello",
                       "event_id": "e", "schema": "1.0", "ts": "2026-12-11T10:00:00.000Z", "seq": 1,
                       "source": "nova", "payload": {"server_nonce": "short"}}),
        ("job", {"job_id": "j", "kind": "k", "state": "failed", "progress": 0.5, "phase": "p",
                 "created_at": "t", "updated_at": "t"}),
        ("capability-manifest", {"capabilities": [{"id": "x", "supported": False, "available": True,
                                 "permission_required": "READ_EVERYTHING", "granted": False, "provider": "p",
                                 "platforms": [], "limitations": [], "version": "1.0"}]}),
    ]
    for name, msg in bad:
        if jsonschema.Draft202012Validator(by_name[name], registry=registry).is_valid(msg):
            print(f"negative sample unexpectedly valid for {name}: {msg}", file=sys.stderr)
            failures += 1

    required = {"handshake", "request", "response", "event", "capability-manifest", "job"}
    missing = required - counts.keys()
    if missing:
        print(f"no samples recorded for: {sorted(missing)}", file=sys.stderr)
        failures += 1
    summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    print(f"validated {sum(counts.values())} messages ({summary}); {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
