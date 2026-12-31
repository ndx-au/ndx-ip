# SPDX-License-Identifier: Apache-2.0
"""Verify reproducible release builder, workflow hygiene, and service templates."""

import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
RELEASE_SCRIPT = REPO_ROOT / "tools" / "release.sh"
RELEASE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release.yml"
DEPLOY_DIR = REPO_ROOT / "deploy"


def validate_systemd_unit(name: str, text: str) -> None:
    """Validate required hardening and exact capability directives on a systemd unit."""
    lines = [line.strip() for line in text.splitlines()]
    required_substrings = [
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "UMask=0077",
        "RestrictAddressFamilies=",
        "StateDirectory=",
        "--log-format json",
    ]
    for directive in required_substrings:
        if directive not in text:
            raise AssertionError(f"{name} missing {directive}")

    cap_bounds = [line for line in lines if line.startswith("CapabilityBoundingSet=")]
    cap_ambient = [line for line in lines if line.startswith("AmbientCapabilities=")]
    if name == "ndx-netd.service":
        if cap_bounds != ["CapabilityBoundingSet=CAP_CHOWN"]:
            raise AssertionError(
                f"{name} must set exact CapabilityBoundingSet=CAP_CHOWN for separate-UID socket chown, got {cap_bounds}"
            )
        if cap_ambient != ["AmbientCapabilities=CAP_CHOWN"]:
            raise AssertionError(
                f"{name} must set exact AmbientCapabilities=CAP_CHOWN for separate-UID socket chown, got {cap_ambient}"
            )
        if "RuntimeDirectory=ndx-netd" not in lines:
            raise AssertionError(f"{name} missing RuntimeDirectory=ndx-netd")
    else:
        if cap_bounds != ["CapabilityBoundingSet="]:
            raise AssertionError(
                f"{name} must keep empty CapabilityBoundingSet=, got {cap_bounds}"
            )
        if cap_ambient != ["AmbientCapabilities="]:
            raise AssertionError(
                f"{name} must keep empty AmbientCapabilities=, got {cap_ambient}"
            )

    if name == "ndx-relay.service" and "ExecReload=/bin/kill -HUP $MAINPID" not in lines:
        raise AssertionError(f"{name} missing ExecReload=/bin/kill -HUP $MAINPID")


class ReleaseBuilderAndDeployTests(unittest.TestCase):
    def test_shell_syntax(self):
        scripts = [
            RELEASE_SCRIPT,
            *sorted((DEPLOY_DIR / "openbsd" / "rc.d").glob("*")),
            *sorted((DEPLOY_DIR / "freebsd" / "rc.d").glob("*")),
        ]
        self.assertEqual(len(scripts), 7, f"expected 7 scripts, got {scripts}")
        for script in scripts:
            res = subprocess.run(
                ["sh", "-n", str(script)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"sh -n failed for {script}: {res.stderr}")

    def test_systemd_hardening_directives(self):
        units = sorted((DEPLOY_DIR / "systemd").glob("*.service"))
        self.assertEqual(
            [u.name for u in units],
            ["ndx-ipd.service", "ndx-netd.service", "ndx-relay.service"],
        )
        for unit in units:
            validate_systemd_unit(unit.name, unit.read_text(encoding="utf-8"))

        readme = (DEPLOY_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("CAP_CHOWN", readme)
        self.assertIn("os.Chown", readme)
        self.assertIn("0600", readme)
        self.assertNotIn("0666", readme, "deploy/README.md must not claim 0666 broker.sock")

    def test_systemd_capability_known_bad_controls(self):
        netd_text = (DEPLOY_DIR / "systemd" / "ndx-netd.service").read_text(encoding="utf-8")
        ipd_text = (DEPLOY_DIR / "systemd" / "ndx-ipd.service").read_text(encoding="utf-8")
        relay_text = (DEPLOY_DIR / "systemd" / "ndx-relay.service").read_text(encoding="utf-8")

        # Known-bad control 1: dropping CAP_CHOWN on ndx-netd.service breaks separate-UID os.Chown.
        bad_netd_empty = netd_text.replace(
            "CapabilityBoundingSet=CAP_CHOWN", "CapabilityBoundingSet="
        ).replace("AmbientCapabilities=CAP_CHOWN", "AmbientCapabilities=")
        with self.assertRaises(AssertionError):
            validate_systemd_unit("ndx-netd.service", bad_netd_empty)

        # Known-bad control 2: over-granting capabilities on ndx-netd.service must fail.
        bad_netd_extra = netd_text.replace(
            "CapabilityBoundingSet=CAP_CHOWN", "CapabilityBoundingSet=CAP_CHOWN CAP_NET_ADMIN"
        )
        with self.assertRaises(AssertionError):
            validate_systemd_unit("ndx-netd.service", bad_netd_extra)

        # Known-bad control 3: non-empty capabilities on ndx-ipd.service or ndx-relay.service must fail.
        bad_ipd = ipd_text.replace("CapabilityBoundingSet=", "CapabilityBoundingSet=CAP_CHOWN")
        with self.assertRaises(AssertionError):
            validate_systemd_unit("ndx-ipd.service", bad_ipd)

        bad_relay = relay_text.replace(
            "AmbientCapabilities=", "AmbientCapabilities=CAP_NET_BIND_SERVICE"
        )
        with self.assertRaises(AssertionError):
            validate_systemd_unit("ndx-relay.service", bad_relay)

    def test_bsd_rc_templates_structure(self):
        for name in ("ndx_ipd", "ndx_relay", "ndx_netd"):
            obsd = (DEPLOY_DIR / "openbsd" / "rc.d" / name).read_text(encoding="utf-8")
            self.assertIn(". /etc/rc.d/rc.subr", obsd)
            self.assertIn("rc_bg=YES", obsd)
            self.assertIn("rc_cmd $1", obsd)
            self.assertIn("daemon_user=", obsd)
            if name == "ndx_relay":
                self.assertIn("rc_reload=YES", obsd)

            fbsd = (DEPLOY_DIR / "freebsd" / "rc.d" / name).read_text(encoding="utf-8")
            self.assertIn(f"# PROVIDE: {name}", fbsd)
            self.assertIn("# REQUIRE: NETWORKING", fbsd)
            self.assertIn("# KEYWORD: shutdown", fbsd)
            self.assertIn(". /etc/rc.subr", fbsd)
            self.assertIn('command="/usr/sbin/daemon"', fbsd)
            if name == "ndx_relay":
                self.assertIn('extra_commands="reload"', fbsd)

    def test_release_workflow_least_privilege(self):
        text = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("runs-on: ubuntu-latest", text)
        self.assertIn("persist-credentials: false", text)
        self.assertIn("contents: read", text)
        self.assertIn("startsWith(github.ref, 'refs/tags/v')", text)
        self.assertIn("tools/release.sh", text)
        self.assertIn("diff -u", text)
        self.assertIn("sha256sum -c SHA256SUMS", text)

    def test_reproducible_build_and_known_bad_controls(self):
        if shutil.which("go") is None or shutil.which("readelf") is None:
            self.skipTest("go and readelf required")

        targets = os.environ.get("NDX_RELEASE_TARGETS", "linux/amd64")
        version = "v0.1.0-test"
        env = os.environ.copy()
        env["SOURCE_DATE_EPOCH"] = "1700000000"
        env["GOFLAGS"] = env.get("GOFLAGS", "-p=1")

        with tempfile.TemporaryDirectory() as tmp:
            out1 = Path(tmp) / "out1"
            out2 = Path(tmp) / "out2"
            for out in (out1, out2):
                res = subprocess.run(
                    [
                        "sh",
                        str(RELEASE_SCRIPT),
                        "--version",
                        version,
                        "--out-dir",
                        str(out),
                        "--targets",
                        targets,
                        "--verify",
                    ],
                    cwd=REPO_ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, f"release.sh failed:\n{res.stdout}\n{res.stderr}")

            sums1 = (out1 / "SHA256SUMS").read_text(encoding="utf-8")
            sums2 = (out2 / "SHA256SUMS").read_text(encoding="utf-8")
            self.assertEqual(sums1, sums2, "SHA256SUMS differed between independent builds")

            archive1 = (out1 / f"ndx-ip_{version}_linux_amd64.tar.gz").read_bytes()
            archive2 = (out2 / f"ndx-ip_{version}_linux_amd64.tar.gz").read_bytes()
            self.assertEqual(archive1, archive2, "archive bytes differed between builds")

            with tarfile.open(out1 / f"ndx-ip_{version}_linux_amd64.tar.gz") as archive:
                for name in ("ndx-setup", "JetBrainsMono-OFL.txt", "PlusJakartaSans-OFL.txt"):
                    member = archive.getmember(f"ndx-ip_{version}_linux_amd64/{name}")
                    self.assertTrue(member.isfile())
                    self.assertGreater(member.size, 0)

            # Known-bad control 1: flipping one byte in archive must fail checksum verification.
            tampered = bytearray(archive1)
            tampered[-1] ^= 0x01
            (out1 / f"ndx-ip_{version}_linux_amd64.tar.gz").write_bytes(bytes(tampered))
            bad_sum = subprocess.run(
                [
                    "sh",
                    str(RELEASE_SCRIPT),
                    "--version",
                    version,
                    "--out-dir",
                    str(out1),
                    "--verify-only",
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_sum.returncode, 0, "tampered archive unexpectedly passed verify-only")

            # Known-bad control 2: dynamically linked host binary fails static ELF check.
            dyn_bin = Path("/bin/sh")
            if dyn_bin.exists():
                bad_elf = subprocess.run(
                    ["sh", str(RELEASE_SCRIPT), "--check-static-elf", str(dyn_bin)],
                    cwd=REPO_ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(bad_elf.returncode, 0, "/bin/sh unexpectedly passed static ELF check")

            # Known-bad control 3: unstamped build reports 0.0.0-dev and mismatches release version.
            unstamped = Path(tmp) / "ndxctl-unstamped"
            build_env = env.copy()
            build_env["CGO_ENABLED"] = "0"
            build = subprocess.run(
                ["go", "build", "-o", str(unstamped), "./cmd/ndxctl"],
                cwd=REPO_ROOT,
                env=build_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            ver = subprocess.run(
                [str(unstamped), "--version"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ver.returncode, 0, ver.stderr)
            self.assertEqual(ver.stdout.strip(), "ndxctl 0.0.0-dev")
            self.assertNotEqual(ver.stdout.strip(), f"ndxctl {version}")
