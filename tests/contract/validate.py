#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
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
    params_defs = by_name["params"]["$defs"]
    for lineno, line in enumerate(pathlib.Path(sys.argv[2]).read_text().splitlines(), 1):
        entry = json.loads(line)
        name = entry["schema"]
        if name == "method-list":  # every method of the SDK's table has a params schema, and nothing else
            methods = set(entry["message"])
            schema_methods = {k for k in params_defs if "." in k}
            for m in sorted(methods ^ schema_methods):
                failures += 1
                print(f"params.schema.json and the method table differ on: {m}", file=sys.stderr)
            continue
        # Requests are also checked against their method's params schema.
        names = [name, "params"] if name == "request" else [name]
        for schema_name in names:
            validator = jsonschema.Draft202012Validator(by_name[schema_name], registry=registry)
            counts[schema_name] = counts.get(schema_name, 0) + 1
            for err in validator.iter_errors(entry["message"]):
                failures += 1
                print(f"line {lineno} ({schema_name}): {err.message} at {list(err.absolute_path)}", file=sys.stderr)

    # Negative samples: each must be rejected, proving the schemas are not vacuous.
    bad = [
        ("request", {"protocol": "nova.bridge", "version": "1.0", "id": "x", "method": "a.b", "seq": 0}),
        ("request", {"protocol": "nova.bridge", "version": "2.0", "id": "x", "method": "a.b"}),
        ("response", {"protocol": "nova.bridge", "version": "1.0", "id": "x", "status": "success"}),
        ("response", {"protocol": "nova.bridge", "version": "1.0", "id": "x", "status": "error",
                      "error": {"code": "INTERNAL", "message": "m"}}),
        ("handshake", {"protocol": "nova.bridge", "version": "1.0", "type": "event", "event": "hello",
                       "event_id": "e", "schema": "1.0", "ts": "2026-12-11T10:00:00.000Z", "seq": 1,
                       "source": "nova", "payload": {"server_nonce": "short"}}),
        ("job", {"job_id": "j", "kind": "k", "state": "failed", "progress": 0.5, "phase": "p",
                 "created_at": "t", "updated_at": "t"}),
        ("params", {"method": "jobs.get", "params": {}}),
        ("params", {"method": "auth.login", "params": {"device_id": "d", "client_nonce": "00", "proof": "0" * 64}}),
        ("params", {"method": "events.subscribe", "params": {"events": ["Job.*"]}}),
        ("params", {"method": "games.getLibrary", "params": {"limit": 201}}),
        ("params", {"method": "files.list", "params": {"root": "usb0", "path": "a/../b"}}),
        ("params", {"method": "files.stat", "params": {"path": "a"}}),
        ("params", {"method": "klog.read", "params": {"limit": 0}}),
        ("params", {"method": "console.notify", "params": {"text": "x" * 121}}),
        ("params", {"method": "storage.getSpace", "params": {"disk": "/user"}}),
        ("params", {"method": "auth.pair.begin", "params": {"client_name": "c", "client_kind": "tv", "client_nonce": "0" * 32,
                                                            "requested_scopes": ["READ_DISCOVERIES"]}}),
        ("capability-manifest", {"capabilities": [{"id": "x", "supported": False, "available": True,
                                 "permission_required": "READ_EVERYTHING", "granted": False, "provider": "p",
                                 "platforms": [], "limitations": [], "version": "1.0"}]}),
    ]
    for name, msg in bad:
        if jsonschema.Draft202012Validator(by_name[name], registry=registry).is_valid(msg):
            print(f"negative sample unexpectedly valid for {name}: {msg}", file=sys.stderr)
            failures += 1

    # The optional bridge_release (PROTOCOL.md 4.3); without it: the recorded hello.
    hello = {"protocol": "nova.bridge", "version": "1.0", "type": "event", "event": "hello", "event_id": "e",
             "schema": "1.0", "ts": "2026-12-11T10:00:00.000Z", "seq": 1, "source": "nova",
             "payload": {"server_nonce": "0" * 32, "bridge_version": "0.1.0", "protocol_versions": ["1.0"],
                         "provider": "p"}}
    for value, valid in [("0.1.0-dev.3", True), ("0.1.0-dev.12", True), ("1.0.0", True), ("0.1.0-local", True),
                         ("v0.1.0-dev.3", False), ("0.1.0-dev.0", False), ("0.1.0-dev.03", False), ("0.1.0-dev", False),
                         ("0.1", False), ("0.1.0-beta.1", False), ("", False), (3, False), ("1" * 33, False)]:
        hello["payload"]["bridge_release"] = value
        if jsonschema.Draft202012Validator(by_name["handshake"], registry=registry).is_valid(hello) != valid:
            print(f"handshake: bridge_release {value!r} must be {'valid' if valid else 'refused'}", file=sys.stderr)
            failures += 1

    required = {"handshake", "request", "params", "response", "event", "capability-manifest", "job"}
    missing = required - counts.keys()
    if missing:
        print(f"no samples recorded for: {sorted(missing)}", file=sys.stderr)
        failures += 1
    summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    print(f"validated {sum(counts.values())} messages ({summary}); {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
