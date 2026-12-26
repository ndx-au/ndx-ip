# SPDX-License-Identifier: Apache-2.0
"""Fixture conformance and unit tests for the Python ndx_broker SDK."""

import base64
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest

SDK_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = SDK_ROOT.parent.parent
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

from ndx_broker import (
    BrokerClient,
    BrokerError,
    Call,
    MAX_RESPONSE_BYTES,
    PNX1Error,
    decode_request,
    decode_response,
    encode_request,
    encode_response,
    parse_discovery,
    parse_response,
    parse_summary,
    parse_verified_service,
    valid_error_response,
    validate_call_payload,
    validate_verify_payload,
)


PROTOCOL_FIXTURES = REPO_ROOT / "broker" / "testdata" / "protocol.json"
PNX1_FIXTURES = REPO_ROOT / "ingress" / "phc" / "testdata" / "frames.json"


class ProtocolFixtureTests(unittest.TestCase):
    def test_all_28_broker_protocol_vectors(self):
        cases = json.loads(PROTOCOL_FIXTURES.read_text(encoding="utf-8"))
        self.assertEqual(len(cases), 28, "expected all 28 broker protocol vectors")

        seen: dict[str, list[bool]] = {}
        expected_kinds = {"identity", "resolve", "verify", "verified", "call_c1", "call_c2", "response", "error"}

        for idx, tc in enumerate(cases):
            kind = tc["kind"]
            want_valid = tc["valid"]
            payload = tc["payload"]
            with self.subTest(index=idx, kind=kind, valid=want_valid):
                self.assertIn(kind, expected_kinds)
                got_valid = True
                round_tripped = None
                try:
                    if kind == "identity":
                        round_tripped = parse_summary(payload).to_dict()
                    elif kind == "resolve":
                        round_tripped = parse_discovery(payload).to_dict()
                    elif kind == "verify":
                        ref, ev = validate_verify_payload(payload)
                        round_tripped = ref.to_dict()
                        if ev is not None:
                            round_tripped["evidence"] = base64.b64encode(ev).decode("ascii")
                    elif kind == "verified":
                        round_tripped = parse_verified_service(payload).to_dict()
                    elif kind == "call_c1":
                        round_tripped = validate_call_payload(payload, expected_consequence=1).to_dict()
                    elif kind == "call_c2":
                        round_tripped = validate_call_payload(payload, expected_consequence=2).to_dict()
                    elif kind == "response":
                        round_tripped = parse_response(payload).to_dict()
                    elif kind == "error":
                        got_valid = valid_error_response(payload.get("status"), payload.get("body"))
                    else:
                        self.fail(f"unknown kind {kind}")
                except ValueError:
                    got_valid = False

                self.assertEqual(got_valid, want_valid, f"vector #{idx} ({kind}) mismatch: {payload}")
                flags = seen.setdefault(kind, [False, False])
                if want_valid:
                    flags[0] = True
                    if round_tripped is not None:
                        self.assertEqual(round_tripped, payload, f"round-trip mismatch for {kind}")
                else:
                    flags[1] = True

        self.assertEqual(set(seen.keys()), expected_kinds)
        for kind, flags in seen.items():
            self.assertEqual(flags, [True, True], f"incomplete positive/negative vectors for {kind}")

    def test_all_pnx1_frame_vectors(self):
        cases = json.loads(PNX1_FIXTURES.read_text(encoding="utf-8"))
        self.assertEqual(len(cases), 34, "expected all 34 PNX1 frame vectors")

        valid_count = 0
        invalid_count = 0
        for tc in cases:
            name = tc["name"]
            direction = tc["direction"]
            want_valid = tc["valid"]
            raw = base64.b64decode(tc["frame_base64"])
            with self.subTest(name=name, direction=direction, valid=want_valid):
                if direction == "request":
                    if want_valid:
                        meta, body = decode_request(raw)
                        reencoded = encode_request(meta, body)
                        meta2, body2 = decode_request(reencoded)
                        self.assertEqual(meta2, meta)
                        self.assertEqual(body2, body)
                        valid_count += 1
                    else:
                        with self.assertRaises(PNX1Error):
                            decode_request(raw)
                        invalid_count += 1
                elif direction == "response":
                    if want_valid:
                        meta, body = decode_response(raw)
                        reencoded = encode_response(meta, body)
                        meta2, body2 = decode_response(reencoded)
                        self.assertEqual(meta2, meta)
                        self.assertEqual(body2, body)
                        valid_count += 1
                    else:
                        with self.assertRaises(PNX1Error):
                            decode_response(raw)
                        invalid_count += 1
                else:
                    self.fail(f"unknown direction {direction}")

        self.assertEqual(valid_count, 3)
        self.assertEqual(invalid_count, 31)

    def test_client_side_c1_c2_and_error_controls(self):
        # Negative control: C2 without operation_id must fail validation.
        with self.assertRaises(ValueError):
            validate_call_payload(
                {
                    "name": "provider.default.ndx.internal",
                    "service_name": "jobs",
                    "action": "invoke",
                    "consequence": 2,
                    "method": "POST",
                    "path": "/jobs/1",
                }
            )
        # Negative control: C1 with body or operation_id must fail validation.
        with self.assertRaises(ValueError):
            validate_call_payload(
                {
                    "name": "provider.default.ndx.internal",
                    "service_name": "inventory",
                    "action": "read",
                    "consequence": 1,
                    "method": "GET",
                    "path": "/inventory",
                    "body": base64.b64encode(b"x").decode("ascii"),
                }
            )
        err = BrokerError("REPLAY", 403, "REPLAY")
        self.assertEqual(err.code, "REPLAY")
        self.assertEqual(err.status, 403)
        self.assertIn("REPLAY", str(err))

    def test_response_size_cap_2mib(self):
        with tempfile.TemporaryDirectory() as tmp:
            sock_path = str(Path(tmp) / "oversized.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sock_path)
            srv.listen(1)

            def serve_once():
                conn, _ = srv.accept()
                try:
                    conn.recv(4096)
                    body = b"A" * (MAX_RESPONSE_BYTES + 16)
                    header = (
                        f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                    ).encode("ascii")
                    conn.sendall(header + body)
                except OSError:
                    pass
                finally:
                    conn.close()
                    srv.close()

            t = threading.Thread(target=serve_once, daemon=True)
            t.start()
            client = BrokerClient(sock_path, timeout=5.0)
            with self.assertRaises(BrokerError) as ctx:
                client.identity()
            self.assertEqual(ctx.exception.code, "LIMIT")
            self.assertEqual(ctx.exception.status, 413)
            t.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
