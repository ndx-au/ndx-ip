# SPDX-License-Identifier: Apache-2.0
"""Validate external qualification drill scripts and public-repo hygiene."""

from pathlib import Path
import platform
import re
import subprocess
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
QUAL_DIR = REPO_ROOT / "tools" / "qualification"
RUNBOOK = REPO_ROOT / "docs" / "qualification-drills.md"


class QualificationScriptTests(unittest.TestCase):
    def test_scripts_exist_and_pass_sh_syntax(self):
        scripts = sorted(QUAL_DIR.glob("*.sh"))
        self.assertEqual(
            [s.name for s in scripts],
            [
                "drill1_separate_uid_failover.sh",
                "drill2_multihost_nat_relay.sh",
                "drill3_native_bsd_macos.sh",
            ],
        )
        for script in scripts:
            syn = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(syn.returncode, 0, f"sh -n failed for {script.name}: {syn.stderr}")
            hlp = subprocess.run(["sh", str(script), "--help"], capture_output=True, text=True, check=False)
            self.assertEqual(hlp.returncode, 0, f"--help failed for {script.name}: {hlp.stderr}")
            self.assertIn("Usage:", hlp.stderr)

    def test_drill3_refuses_to_spoof_on_linux(self):
        if platform.system() != "Linux":
            self.skipTest("anti-spoofing Linux guard test only applies on Linux")
        res = subprocess.run(
            ["sh", str(QUAL_DIR / "drill3_native_bsd_macos.sh")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res.returncode, 0, "drill3 unexpectedly succeeded on Linux")
        self.assertIn("requires native OpenBSD, FreeBSD, or Darwin", res.stderr)

    def test_public_repo_hygiene(self):
        self.assertTrue(RUNBOOK.is_file(), "docs/qualification-drills.md missing")
        forbidden = [
            re.compile(r"/mnt/build"),
            re.compile(r"\.lan\b"),
            re.compile(r"\.ts\.net\b"),
            re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),
        ]
        files = [RUNBOOK, *sorted(QUAL_DIR.glob("*.sh"))]
        for f in files:
            text = f.read_text(encoding="utf-8")
            for pat in forbidden:
                self.assertIsNone(pat.search(text), f"forbidden pattern {pat.pattern} found in {f}")
