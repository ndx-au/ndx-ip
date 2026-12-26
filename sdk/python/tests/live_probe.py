#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Live ndx-netd Unix-socket integration probe for the Python SDK.

Invoked by cmd/ndx-netd/sdk_integration_test.go against a live Mode 0 overlay
pair with NDX_BROKER_SOCKET, NDX_PROVIDER_NAME, and NDX_PROVIDER_DEVICE_ID set.
"""

import json
import os
from pathlib import Path
import sys

SDK_ROOT = Path(__file__).resolve().parent.parent
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

from ndx_broker import BrokerClient, BrokerError, Call, ServiceRef, decode_device_id


def main() -> int:
    sock = os.environ["NDX_BROKER_SOCKET"]
    provider_name = os.environ["NDX_PROVIDER_NAME"]
    provider_id = os.environ["NDX_PROVIDER_DEVICE_ID"]
    jobs_id = os.environ.get("NDX_JOBS_DEVICE_ID", provider_id)

    client = BrokerClient(sock)

    # 1. identity()
    me = client.identity()
    assert me.device_id.startswith("ndi:"), f"bad device_id: {me.device_id}"
    assert me.generation >= 1, f"bad generation: {me.generation}"
    assert me.peers >= 1, f"expected >= 1 peer, got {me.peers}"

    # 2. resolve()
    disc = client.resolve(provider_name)
    assert disc.device_id == provider_id, f"resolve device mismatch: {disc.device_id} != {provider_id}"
    assert not disc.stale, "unexpected stale discovery"
    svc_names = {s.name for s in disc.services}
    assert "inventory" in svc_names, f"missing inventory service: {svc_names}"
    inv = next(s for s in disc.services if s.name == "inventory")

    # 3. verify()
    verified = client.verify(
        ServiceRef(
            provider=decode_device_id(disc.device_id),
            name=inv.name,
            action="read",
            port=inv.port,
            protocol=inv.protocol,
            class_level=1,
        )
    )
    assert verified.generation >= 1
    assert verified.ref.name == "inventory"

    # 4. C1 call() (GET)
    c1_resp = client.call(
        Call(
            name=provider_name,
            service_name="inventory",
            action="read",
            consequence=1,
            method="GET",
            path="/inventory",
        )
    )
    assert c1_resp.status == 200, f"C1 status={c1_resp.status}"
    assert json.loads(c1_resp.body.decode("utf-8")) == {"ok": "c1"}

    # 5. C2 call() (POST with operation_id)
    c2_resp = client.call(
        Call(
            target_device_id=jobs_id,
            service_name="jobs",
            action="invoke",
            consequence=2,
            method="POST",
            path="/jobs/1",
            operation_id="py-op-1",
            content_type="application/json",
            body=b'{"item":1}',
        )
    )
    assert c2_resp.status == 200, f"C2 status={c2_resp.status}"
    assert json.loads(c2_resp.body.decode("utf-8")) == {"op": "py-op-1", "item": 1}

    # 6. diagnostics()
    diag = client.diagnostics()
    assert diag.generation >= 1 and not diag.stale

    # --- Mandatory known-bad controls against live Unix socket ---

    # Control A: Reusing an Ndx-Request-Id nonce fails closed with HTTP 403 / REPLAY.
    _, nonce = client._identity_with_nonce()
    raw_c1 = json.dumps(
        Call(
            name=provider_name,
            service_name="inventory",
            action="read",
            consequence=1,
            method="GET",
            path="/inventory",
        ).to_dict()
    ).encode("utf-8")
    st1, _, _ = client._raw_request("POST", "call", body=raw_c1, headers={"Ndx-Request-Id": nonce, "Content-Type": "application/json"})
    assert st1 == 200, f"first nonce use failed with {st1}"
    st2, _, raw2 = client._raw_request("POST", "call", body=raw_c1, headers={"Ndx-Request-Id": nonce, "Content-Type": "application/json"})
    assert st2 == 403 and raw2.decode("utf-8").strip() == "REPLAY", f"nonce replay got {st2} {raw2!r}"

    # Control B: C2 write without operation_id fails client-side AND raw server-side (403 DENIED).
    try:
        client.call(
            Call(
                target_device_id=jobs_id,
                service_name="jobs",
                action="invoke",
                consequence=2,
                method="POST",
                path="/jobs/1",
                body=b"{}",
            )
        )
        raise AssertionError("client accepted C2 call without operation_id")
    except ValueError:
        pass
    _, nonce_c2 = client._identity_with_nonce()
    raw_bad_c2 = json.dumps(
        {
            "target_device_id": jobs_id,
            "service_name": "jobs",
            "action": "invoke",
            "consequence": 2,
            "method": "POST",
            "path": "/jobs/1",
            "content_type": "application/json",
            "body": "e30=",
        }
    ).encode("utf-8")
    st_c2, _, body_c2 = client._raw_request(
        "POST", "call", body=raw_bad_c2, headers={"Ndx-Request-Id": nonce_c2, "Content-Type": "application/json"}
    )
    assert st_c2 == 403 and body_c2.decode("utf-8").strip() == "DENIED", f"raw C2 missing op_id got {st_c2} {body_c2!r}"

    # Control C: Unauthorized service or action fails closed with HTTP 403 / DENIED.
    for bad_call in (
        Call(name=provider_name, service_name="forbidden", action="read", consequence=1, method="GET", path="/forbidden"),
        Call(target_device_id=jobs_id, service_name="jobs", action="delete", consequence=2, method="POST", path="/jobs/1", operation_id="py-bad-1", body=b"{}"),
    ):
        try:
            client.call(bad_call)
            raise AssertionError(f"unauthorized call succeeded: {bad_call}")
        except BrokerError as err:
            assert err.status == 403 and err.code == "DENIED", f"unexpected error: {err}"

    # Control D: C1 with operation_id or body fails closed client-side AND raw server-side.
    for bad_c1 in (
        Call(name=provider_name, service_name="inventory", action="read", consequence=1, method="GET", operation_id="bad"),
        Call(name=provider_name, service_name="inventory", action="read", consequence=1, method="GET", body=b"abc"),
    ):
        try:
            client.call(bad_c1)
            raise AssertionError(f"bad C1 accepted: {bad_c1}")
        except ValueError:
            pass
    _, nonce_c1 = client._identity_with_nonce()
    st_c1, _, body_c1 = client._raw_request(
        "POST",
        "call",
        body=json.dumps(
            {
                "name": provider_name,
                "service_name": "inventory",
                "action": "read",
                "consequence": 1,
                "operation_id": "unexpected",
            }
        ).encode("utf-8"),
        headers={"Ndx-Request-Id": nonce_c1, "Content-Type": "application/json"},
    )
    assert st_c1 == 403 and body_c1.decode("utf-8").strip() == "DENIED", f"raw C1 with op_id got {st_c1} {body_c1!r}"

    print("PYTHON_LIVE_BROKER_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
