#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Starts a Bridge process, runs nova-conformance against it, stops it.

    run_with_bridge.py --conformance PATH [--host 127.0.0.1] [-- conformance args] -- BRIDGE COMMAND...

The bridge command must listen on an ephemeral or given port and print it on
stdout ("...:PORT/nova/v1" or "... port PORT ..."), and print the pairing code
as "PAIRING CODE ...: NNNNNN" when pairing starts. Works with nova-mock-bridge
(--port 0) and NOVA-HEN's nova-bridge-host (--port 0). Exit status is the
conformance tool's.
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

PORT_RE = re.compile(r"(?::(\d+)/nova/v1|listening on port (\d+))")
CODE_RE = re.compile(r"PAIRING CODE.*?(\d{6})\s*$")


def main() -> int:
    argv = sys.argv[1:]
    if "--" not in argv:
        print(__doc__, file=sys.stderr)
        return 2
    split = len(argv) - 1 - argv[::-1].index("--")  # last "--" separates the bridge command
    ours, bridge_cmd = argv[:split], argv[split + 1:]
    extra = []
    if "--" in ours:
        i = ours.index("--")
        ours, extra = ours[:i], ours[i + 1:]
    p = argparse.ArgumentParser()
    p.add_argument("--conformance", required=True)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--startup-timeout", type=float, default=20.0)
    args = p.parse_args(ours)
    if not bridge_cmd:
        print("missing bridge command", file=sys.stderr)
        return 2
    if os.path.exists(bridge_cmd[0]):  # the bridge runs in a temp dir (its data dir)
        bridge_cmd[0] = os.path.abspath(bridge_cmd[0])

    with tempfile.TemporaryDirectory() as tmp:
        code_file = os.path.join(tmp, "code.txt")
        open(code_file, "w").close()
        bridge = subprocess.Popen(bridge_cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, cwd=tmp)
        port = []
        port_seen = threading.Event()

        def pump():
            for line in bridge.stdout:
                m = PORT_RE.search(line)
                if m and not port:
                    port.append(int(m.group(1) or m.group(2)))
                    port_seen.set()
                c = CODE_RE.search(line)
                if c:
                    with open(code_file, "w") as f:  # code only, never echoed
                        f.write(c.group(1) + "\n")

        threading.Thread(target=pump, daemon=True).start()
        try:
            if not port_seen.wait(args.startup_timeout):
                print("bridge did not report a port", file=sys.stderr)
                return 2
            url = f"ws://{args.host}:{port[0]}/nova/v1"
            cmd = [args.conformance, url, "--code-file", code_file, "--code-timeout-ms", "20000"] + extra
            return subprocess.call(cmd)
        finally:
            bridge.terminate()
            try:
                bridge.wait(5)
            except subprocess.TimeoutExpired:
                bridge.kill()
            time.sleep(0.1)


if __name__ == "__main__":
    sys.exit(main())
