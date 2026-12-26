# SPDX-License-Identifier: Apache-2.0
"""Validate external qualification drill scripts and public-repo hygiene."""

import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
QUAL_DIR = REPO_ROOT / "tools" / "qualification"
RUNBOOK = REPO_ROOT / "docs" / "qualification-drills.md"


def _extract_shell_functions(script: Path, names: tuple[str, ...]) -> str:
    """Extract top-level POSIX function definitions from a drill script for isolated testing."""
    lines = script.read_text(encoding="utf-8").splitlines()
    out: list[str] = []
    i = 0
    while i < len(lines):
        matched = next((n for n in names if lines[i].startswith(f"{n}() {{")), None)
        if matched is not None:
            out.append(lines[i])
            i += 1
            while i < len(lines):
                out.append(lines[i])
                if lines[i] == "}":
                    break
                i += 1
        i += 1
    return "\n".join(out) + "\n"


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

    def test_drill1_run_as_su_fallback_preserves_argv(self):
        drill1 = QUAL_DIR / "drill1_separate_uid_failover.sh"
        text = drill1.read_text(encoding="utf-8")
        self.assertNotIn("su -s", text, "drill1 must not use non-portable su -s")
        self.assertNotIn('-c "$*"', text, "drill1 must not flatten argv with $*" )

        funcs = _extract_shell_functions(drill1, ("shell_quote_args", "run_as"))
        self.assertIn("shell_quote_args()", funcs)
        self.assertIn("run_as()", funcs)

        # Exercise run_as with a mock PATH containing only a portable POSIX su stub
        # (no sudo, no doas) to verify multi-line Python scripts, quotes, metacharacters,
        # spaces, and trailing newlines survive intact.
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "bin"
            fake_bin.mkdir()
            su_stub = fake_bin / "su"
            su_stub.write_text(
                "#!/bin/sh\n"
                "set -eu\n"
                'user="$1"\n'
                'if [ "$2" != "-c" ]; then echo "unexpected su flag: $2" >&2; exit 2; fi\n'
                'cmd="$3"\n'
                'printf "SU_USER=%s\\n" "$user"\n'
                'exec /bin/sh -c "$cmd"\n',
                encoding="utf-8",
            )
            su_stub.chmod(su_stub.stat().st_mode | stat.S_IXUSR)

            harness = Path(tmp) / "harness.sh"
            harness.write_text(
                "#!/bin/sh\nset -eu\n"
                + funcs
                + f'run_as app-client "{sys.executable}" -B -c \'\n'
                "import sys\n"
                'msg = "it\\x27s $HOME `id` \\"ok\\"\\n"\n'
                'print("ARGV_OK:" + "|".join(sys.argv[1:]) + ":" + repr(msg))\n'
                "' 'arg with spaces' \"it's quoted\" '$LITERAL'\n",
                encoding="utf-8",
            )

            env = os.environ.copy()
            env["PATH"] = str(fake_bin)
            res = subprocess.run(
                ["/bin/sh", str(harness)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"su fallback failed:\nstdout={res.stdout}\nstderr={res.stderr}")
            self.assertIn("SU_USER=app-client", res.stdout)
            self.assertIn("ARGV_OK:arg with spaces|it's quoted|$LITERAL:", res.stdout)

            # Known-bad control: when sudo, doas, and su are all unavailable, run_as fails closed.
            empty_bin = Path(tmp) / "empty"
            empty_bin.mkdir()
            env["PATH"] = str(empty_bin)
            fail_res = subprocess.run(
                ["/bin/sh", str(harness)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(fail_res.returncode, 0, "run_as should fail closed when no switcher exists")
            self.assertIn("sudo, doas, or su is required", fail_res.stderr)

    def test_drill3_and_runbook_align_peercred_and_cap_chown(self):
        drill3_text = (QUAL_DIR / "drill3_native_bsd_macos.sh").read_text(encoding="utf-8")
        runbook_text = RUNBOOK.read_text(encoding="utf-8")

        self.assertIn("go test -v -count=1 -run TestSocket ./broker", drill3_text)
        self.assertNotIn("go test -v -count=1 ./internal/peercred", drill3_text)
        self.assertIn("go test -v -count=1 -run TestSocket ./broker", runbook_text)
        self.assertNotIn("go test -v -count=1 ./internal/peercred", runbook_text)

        self.assertIn("CAP_CHOWN", runbook_text)
        self.assertIn("0600", runbook_text)
        self.assertIn("os.Chown", runbook_text)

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
