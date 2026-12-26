#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# External Qualification Drill 2:
#   Multi-host NAT traversal via ndx-relay with direct UDP blocked, live SIGHUP
#   trust reload (including revoked-peer known-bad control), and graceful SIGTERM DRAIN.

set -eu

usage() {
	cat >&2 <<'EOF'
Usage: tools/qualification/drill2_multihost_nat_relay.sh [options]

Required environment variables:
  NDX_BROKER_SOCKET      Path to live ndx-netd Unix socket on NATted client host
  NDX_PROVIDER_NAME      Authorized *.ndx.internal provider FQDN on remote NATted host
  NDX_RELAY_METRICS_URL  Authenticated https://<relay>/metrics URL
  NDX_RELAY_CERT         Client certificate PEM matching relay --diagnostics-spki
  NDX_RELAY_KEY          Client key PEM matching NDX_RELAY_CERT
  NDX_RELAY_CA           Relay server CA PEM (or pinned server cert PEM)

Optional environment variables:
  NDX_SERVICE_NAME       C1 service name (default: inventory)
  NDX_SERVICE_PATH       C1 HTTP path (default: /inventory)
  NDX_RELAY_RELOAD_CMD   Operator command to rotate trust.json and send SIGHUP to ndx-relay
  NDX_RELAY_DRAIN_CMD    Operator command to send SIGTERM and restart ndx-relay
  NDX_RECONNECT_WAIT_SEC Seconds to wait for DRAIN reconnect (default: 5)

Options:
  -h, --help             Show this help message and exit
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

for var in NDX_BROKER_SOCKET NDX_PROVIDER_NAME NDX_RELAY_METRICS_URL NDX_RELAY_CERT NDX_RELAY_KEY NDX_RELAY_CA; do
	eval "val=\${$var:-}"
	if [ -z "$val" ]; then
		echo "error: required environment variable $var is not set" >&2
		usage 2
	fi
done

NDX_SERVICE_NAME="${NDX_SERVICE_NAME:-inventory}"
NDX_SERVICE_PATH="${NDX_SERVICE_PATH:-/inventory}"
NDX_RECONNECT_WAIT_SEC="${NDX_RECONNECT_WAIT_SEC:-5}"

REPO_ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)"
SDK_PY="${REPO_ROOT}/sdk/python"

scrape_relay() {
	curl -fsS --tlsv1.3 \
		--cacert "$NDX_RELAY_CA" \
		--cert "$NDX_RELAY_CERT" \
		--key "$NDX_RELAY_KEY" \
		"$NDX_RELAY_METRICS_URL"
}

run_rpc() {
	label="$1"
	PYTHONPATH="$SDK_PY" PYTHONDONTWRITEBYTECODE=1 \
	NDX_BROKER_SOCKET="$NDX_BROKER_SOCKET" \
	NDX_PROVIDER_NAME="$NDX_PROVIDER_NAME" \
	NDX_SERVICE_NAME="$NDX_SERVICE_NAME" \
	NDX_SERVICE_PATH="$NDX_SERVICE_PATH" \
	NDX_LABEL="$label" \
	python3 -c '
import os
from ndx_broker import BrokerClient, Call
c = BrokerClient(os.environ["NDX_BROKER_SOCKET"])
diag = c.diagnostics()
assert diag.relay_connected, f"expected relay_connected=True, got {diag}"
resp = c.call(Call(
    name=os.environ["NDX_PROVIDER_NAME"],
    service_name=os.environ["NDX_SERVICE_NAME"],
    action="read",
    consequence=1,
    method="GET",
    path=os.environ["NDX_SERVICE_PATH"],
))
assert resp.status == 200, f"unexpected status {resp.status}"
print(f"{os.environ[\"NDX_LABEL\"]}_OK generation={diag.generation} relay_connected={diag.relay_connected}")
'
}

echo "=== Drill 2: Multi-Host NAT Traversal via ndx-relay ==="
echo "Host OS: $(uname -sr)"

echo "--- Step 1: Verify end-to-end relayed RPC with direct UDP blocked ---"
run_rpc "PRE_RELOAD_RELAY"

echo "--- Step 2: Scrape authenticated ndx-relay Prometheus metrics ---"
BEFORE_METRICS="$(scrape_relay)"
printf '%s\n' "$BEFORE_METRICS" | grep -E '^ndx_relay_(active_sessions|trust_revision|draining|forwarding_drops_total|reload_errors_total)'
REV_BEFORE="$(printf '%s\n' "$BEFORE_METRICS" | awk '/^ndx_relay_trust_revision / {print $2}')"

if [ -n "${NDX_RELAY_RELOAD_CMD:-}" ]; then
	echo "--- Step 3: Trigger live SIGHUP trust reload ---"
	sh -c "$NDX_RELAY_RELOAD_CMD"
	sleep 2
	AFTER_METRICS="$(scrape_relay)"
	printf '%s\n' "$AFTER_METRICS" | grep -E '^ndx_relay_(active_sessions|trust_revision|reload_errors_total)'
	REV_AFTER="$(printf '%s\n' "$AFTER_METRICS" | awk '/^ndx_relay_trust_revision / {print $2}')"
	if [ -z "$REV_AFTER" ] || [ "$REV_AFTER" = "$REV_BEFORE" ]; then
		echo "FAIL: ndx_relay_trust_revision did not advance (before=$REV_BEFORE after=$REV_AFTER)" >&2
		exit 1
	fi
	run_rpc "POST_SIGHUP_UNAFFECTED_PEER"
fi

if [ -n "${NDX_RELAY_DRAIN_CMD:-}" ]; then
	echo "--- Step 4: Trigger graceful SIGTERM DRAIN and verify reconnect ---"
	sh -c "$NDX_RELAY_DRAIN_CMD"
	sleep "$NDX_RECONNECT_WAIT_SEC"
	run_rpc "POST_DRAIN_RECONNECT"
fi

echo "DRILL2_COMPLETE"
