# SPDX-License-Identifier: Apache-2.0

import json
from pathlib import Path
import subprocess
import sys
import unittest


class SocketGate(unittest.TestCase):
    def check_events(self, udp_action):
        events = [
            ("cmd/ndxctl", "TestStaticDemo/udp", udp_action),
            ("broker", "TestSocket/peer-credentials", "pass"),
            ("relay", "TestRelayOverlayEndToEnd/tcp", "pass"),
        ]
        stream = "".join(
            json.dumps(dict(Package="github.com/ndx-au/ndx-ip/" + package,
                            Test=test, Action=action)) + "\n"
            for package, test, action in events if action
        )
        result = subprocess.run(
            [sys.executable, Path(__file__).with_name("check_go_test_events.py")],
            input=stream, text=True, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0 if udp_action == "pass" else 1, result.stderr)
        if udp_action != "pass":
            self.assertIn("TestStaticDemo/udp", result.stderr)

    def test_all_pass(self):
        self.check_events("pass")

    def test_skipped(self):
        self.check_events("skip")

    def test_absent(self):
        self.check_events(None)

    def test_failed(self):
        self.check_events("fail")
