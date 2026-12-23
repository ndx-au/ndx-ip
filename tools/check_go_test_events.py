# SPDX-License-Identifier: Apache-2.0
"""Summarize go test -json on stdin and enforce the Linux socket checks."""

import json
import sys
from collections import defaultdict

REQUIRED = {
    ("github.com/ndx-au/ndx-ip/cmd/ndxctl", "TestStaticDemo/udp"),
    ("github.com/ndx-au/ndx-ip/broker", "TestSocket/peer-credentials"),
    ("github.com/ndx-au/ndx-ip/relay", "TestRelayOverlayEndToEnd/tcp"),
}


def main():
    passed = set()
    failed = False
    output = defaultdict(list)
    for line in sys.stdin:
        event = json.loads(line)
        action = event["Action"]
        package = event.get("Package", "")
        test = event.get("Test", "")
        key = (package, test)
        if action == "output":
            output[package].append(event["Output"])
        elif action == "build-output":
            print(event["Output"], end="", file=sys.stderr)
        elif action in ("fail", "build-fail"):
            failed = True
            print(action, package, test, file=sys.stderr)
        if key in REQUIRED and action in ("pass", "skip", "fail"):
            print(action, package, test)
            if action == "pass":
                passed.add(key)
            else:
                failed = True
        if not test and action in ("pass", "skip", "fail"):
            log = output.pop(package, [])
            if action == "fail":
                print("".join(log), end="", file=sys.stderr)
            else:
                print(action, package)

    for package, test in sorted(REQUIRED - passed):
        print("Missing required pass:", package, test, file=sys.stderr)
    return int(failed or passed != REQUIRED)


if __name__ == "__main__":
    sys.exit(main())
