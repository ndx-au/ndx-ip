#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# External Qualification Drill 3:
#   Native OpenBSD, FreeBSD, and macOS (darwin/arm64) test suite and
#   platform Unix peer-credential verification.
#
# Fails closed if invoked on an unsupported OS (such as Linux) to prevent
# accidental or fabricated native BSD/macOS reporting.

set -eu

usage() {
	cat >&2 <<'EOF'
Usage: tools/qualification/drill3_native_bsd_macos.sh [options]

Must be executed natively on OpenBSD, FreeBSD, or macOS (Darwin).
Runs:
  1. CGO_ENABLED=0 go test -v -count=1 -run TestSocket ./broker
     (exercises internal/peercred platform peer-credential checks;
      internal/peercred has no standalone *_test.go files)
  2. CGO_ENABLED=0 go test -count=1 ./...

Options:
  -h, --help    Show this help message and exit
EOF
	exit "${1:-0}"
}

while [ $# -gt 0 ]; do
	case "$1" in
		-h|--help)
			usage 0
			;;
		*)
			echo "error: unknown argument: $1" >&2
			usage 2
			;;
	esac
done

OS_NAME="$(uname -s)"
case "$OS_NAME" in
	OpenBSD|FreeBSD|Darwin)
		;;
	*)
		echo "error: Drill 3 requires native OpenBSD, FreeBSD, or Darwin host (detected: $OS_NAME)" >&2
		exit 1
		;;
esac

REPO_ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)"
cd "$REPO_ROOT"

echo "=== Drill 3: Native ${OS_NAME} Qualification Suite ==="
echo "OS: $(uname -sr)"
echo "Arch: $(uname -m)"
echo "Go: $(go version)"
if git rev-parse HEAD >/dev/null 2>&1; then
	echo "Commit: $(git rev-parse HEAD)"
fi

echo "--- Step 1: Platform Unix peer-credential tests (via ./broker TestSocket) ---"
# internal/peercred has no standalone *_test.go files; its platform peer-credential
# checks are exercised directly through broker/broker_test.go TestSocket.
CGO_ENABLED=0 go test -v -count=1 -run TestSocket ./broker

echo "--- Step 2: Full repository CGO_ENABLED=0 test suite ---"
CGO_ENABLED=0 go test -count=1 ./...

echo "DRILL3_NATIVE_${OS_NAME}_COMPLETE"
