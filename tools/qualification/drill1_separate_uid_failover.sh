#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# External Qualification Drill 1:
#   Separate-UID ndx-netd broker isolation + live 3-node Mode 2 Raft failover.
#
# MUST be executed on a multi-account Unix host with three distinct local UIDs:
#   - UID A: ndx-netd daemon service account
#   - UID B: authorized client account passed via ndx-netd --uid
#   - UID C: unauthorized local account (known-bad peer-credential control)

set -eu

usage() {
	cat >&2 <<'EOF'
Usage: tools/qualification/drill1_separate_uid_failover.sh [options]

Required environment variables (or flags):
  NDX_BROKER_SOCKET      Path to live ndx-netd Unix socket (owned by UID A)
  NDX_CLIENT_USER        Authorized local OS username (UID B, matches --uid)
  NDX_UNAUTH_USER        Unauthorized local OS username (UID C != UID B)
  NDX_PROVIDER_NAME      Authorized *.ndx.internal provider FQDN
  NDX_NETD_METRICS_URL   Loopback ndx-netd metrics URL (e.g. http://127.0.0.1:9100/metrics)
  NDX_IPD_METRICS_URL    Authenticated Mode 2 ndx-ipd /v3/metrics URL (optional if curl flags unset)
  NDX_LEADER_STOP_CMD    Operator command to stop the current Mode 2 Raft leader

Optional environment variables:
  NDX_SERVICE_NAME       C1 service name (default: inventory)
  NDX_SERVICE_PATH       C1 HTTP path (default: /inventory)
  NDX_IPD_CURL_ARGS      Extra curl TLS flags for scraping NDX_IPD_METRICS_URL
  NDX_FAILOVER_WAIT_SEC  Seconds to wait after stopping leader (default: 10)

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

for var in NDX_BROKER_SOCKET NDX_CLIENT_USER NDX_UNAUTH_USER NDX_PROVIDER_NAME NDX_NETD_METRICS_URL NDX_LEADER_STOP_CMD; do
	eval "val=\${$var:-}"
	if [ -z "$val" ]; then
		echo "error: required environment variable $var is not set" >&2
		usage 2
	fi
done

NDX_SERVICE_NAME="${NDX_SERVICE_NAME:-inventory}"
NDX_SERVICE_PATH="${NDX_SERVICE_PATH:-/inventory}"
NDX_FAILOVER_WAIT_SEC="${NDX_FAILOVER_WAIT_SEC:-10}"

CLIENT_UID="$(id -u "$NDX_CLIENT_USER")"
UNAUTH_UID="$(id -u "$NDX_UNAUTH_USER")"
if [ "$CLIENT_UID" = "$UNAUTH_UID" ]; then
	echo "error: NDX_CLIENT_USER ($CLIENT_UID) and NDX_UNAUTH_USER ($UNAUTH_UID) must be distinct UIDs" >&2
	exit 1
fi

if [ ! -S "$NDX_BROKER_SOCKET" ]; then
	echo "error: broker socket not found: $NDX_BROKER_SOCKET" >&2
	exit 1
fi

REPO_ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)"
SDK_PY="${REPO_ROOT}/sdk/python"

shell_quote_args() {
	_sqa_first=1
	for _sqa_arg in "$@"; do
		if [ "$_sqa_first" -eq 0 ]; then
			printf ' '
		fi
		_sqa_first=0
		_sqa_rest="$_sqa_arg"
		printf "'"
		while :; do
			case "$_sqa_rest" in
				*"'"*)
					printf '%s' "${_sqa_rest%%"'"*}"
					printf '%s' "'\\''"
					_sqa_rest="${_sqa_rest#*"'"}"
					;;
				*)
					printf '%s' "$_sqa_rest"
					break
					;;
			esac
		done
		printf "'"
	done
}

run_as() {
	target_user="$1"
	shift
	if command -v sudo >/dev/null 2>&1; then
		sudo -u "$target_user" -- "$@"
	elif command -v doas >/dev/null 2>&1; then
		doas -u "$target_user" -- "$@"
	elif command -v su >/dev/null 2>&1; then
		quoted_cmd="$(shell_quote_args "$@")"
		su "$target_user" -c "exec $quoted_cmd"
	else
		echo "error: sudo, doas, or su is required to execute commands as $target_user" >&2
		return 1
	fi
}

echo "=== Drill 1: Separate-UID ndx-netd + Mode 2 Raft Failover ==="
echo "Host OS: $(uname -sr)"
echo "Client UID: $CLIENT_UID ($NDX_CLIENT_USER), Unauthorized UID: $UNAUTH_UID ($NDX_UNAUTH_USER)"

echo "--- Step 1: Authorized UID B pre-failover identity & C1 call ---"
run_as "$NDX_CLIENT_USER" env PYTHONPATH="$SDK_PY" PYTHONDONTWRITEBYTECODE=1 \
	NDX_BROKER_SOCKET="$NDX_BROKER_SOCKET" \
	NDX_PROVIDER_NAME="$NDX_PROVIDER_NAME" \
	NDX_SERVICE_NAME="$NDX_SERVICE_NAME" \
	NDX_SERVICE_PATH="$NDX_SERVICE_PATH" \
	python3 -c '
import os
from ndx_broker import BrokerClient, Call
c = BrokerClient(os.environ["NDX_BROKER_SOCKET"])
me = c.identity()
resp = c.call(Call(
    name=os.environ["NDX_PROVIDER_NAME"],
    service_name=os.environ["NDX_SERVICE_NAME"],
    action="read",
    consequence=1,
    method="GET",
    path=os.environ["NDX_SERVICE_PATH"],
))
assert resp.status == 200, f"unexpected status {resp.status}"
print(f"PRE_FAILOVER_OK device={me.device_id} generation={me.generation} status={resp.status}")
'

echo "--- Step 2 (Known-bad control): Unauthorized UID C MUST be rejected ---"
if run_as "$NDX_UNAUTH_USER" env PYTHONPATH="$SDK_PY" PYTHONDONTWRITEBYTECODE=1 \
	NDX_BROKER_SOCKET="$NDX_BROKER_SOCKET" \
	python3 -c '
import os
from ndx_broker import BrokerClient
BrokerClient(os.environ["NDX_BROKER_SOCKET"]).identity()
' 2>/dev/null; then
	echo "FAIL: unauthorized UID C ($NDX_UNAUTH_USER) unexpectedly accessed broker socket!" >&2
	exit 1
fi
echo "KNOWN_BAD_CONTROL_OK: unauthorized UID C rejected by kernel peer-credential check"

echo "--- Step 3: Record pre-failover Prometheus telemetry ---"
curl -fsS "$NDX_NETD_METRICS_URL" | grep -E '^ndx_netd_(generation|stale|peers|broker_requests_total)'
if [ -n "${NDX_IPD_METRICS_URL:-}" ]; then
	# shellcheck disable=SC2086
	curl -fsS ${NDX_IPD_CURL_ARGS:-} "$NDX_IPD_METRICS_URL" | grep -E '^ndx_ipd_(generation|raft_leader_id|raft_applied_index)'
fi

echo "--- Step 4: Stop current Mode 2 Raft leader and wait ${NDX_FAILOVER_WAIT_SEC}s ---"
sh -c "$NDX_LEADER_STOP_CMD"
sleep "$NDX_FAILOVER_WAIT_SEC"

echo "--- Step 5: Verify post-failover telemetry and authorized UID B broker RPC ---"
curl -fsS "$NDX_NETD_METRICS_URL" | grep -E '^ndx_netd_(generation|stale|peers|broker_requests_total)'
if [ -n "${NDX_IPD_METRICS_URL:-}" ]; then
	# shellcheck disable=SC2086
	curl -fsS ${NDX_IPD_CURL_ARGS:-} "$NDX_IPD_METRICS_URL" | grep -E '^ndx_ipd_(generation|raft_leader_id|raft_applied_index)'
fi

run_as "$NDX_CLIENT_USER" env PYTHONPATH="$SDK_PY" PYTHONDONTWRITEBYTECODE=1 \
	NDX_BROKER_SOCKET="$NDX_BROKER_SOCKET" \
	NDX_PROVIDER_NAME="$NDX_PROVIDER_NAME" \
	NDX_SERVICE_NAME="$NDX_SERVICE_NAME" \
	NDX_SERVICE_PATH="$NDX_SERVICE_PATH" \
	python3 -c '
import os
from ndx_broker import BrokerClient, Call
c = BrokerClient(os.environ["NDX_BROKER_SOCKET"])
me = c.identity()
resp = c.call(Call(
    name=os.environ["NDX_PROVIDER_NAME"],
    service_name=os.environ["NDX_SERVICE_NAME"],
    action="read",
    consequence=1,
    method="GET",
    path=os.environ["NDX_SERVICE_PATH"],
))
assert resp.status == 200, f"unexpected status {resp.status}"
print(f"POST_FAILOVER_OK device={me.device_id} generation={me.generation} status={resp.status}")
'

echo "DRILL1_COMPLETE"
