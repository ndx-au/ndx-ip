# SPDX-License-Identifier: Apache-2.0
"""Zero-dependency /broker/v1/ Unix-socket client matching broker/broker.go."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import http.client
import ipaddress
import json
import re
import socket
from typing import Any
from urllib.parse import quote


PREFIX = "/broker/v1/"
NONCE_HEADER = "Ndx-Request-Id"
MAX_BODY = 1 << 20
MAX_RESPONSE_BYTES = 2 * MAX_BODY
MAX_C2_BODY = 256 << 10
MAX_WIRE = 1 << 20

BROKER_ERROR_CODES: tuple[str, ...] = (
    "LIMIT",
    "ENCODING",
    "UNSUPPORTED",
    "POLICY",
    "SIGNATURE",
    "TRUST",
    "DENIED",
    "EQUIVOCATION",
    "ROLLBACK",
    "REVOKED",
    "STALE",
    "SCOPE",
    "REPLAY",
    "COLLISION",
    "UNAVAILABLE",
)

_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9_.-]*$")
_OPERATION_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_ACTION_TOKEN_RE = re.compile(r"^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")


class BrokerError(Exception):
    """Typed /broker/v1/ error carrying wire code, HTTP status, and message."""

    def __init__(self, code: str, status: int, message: str = "") -> None:
        self.code = code
        self.status = status
        self.message = message or code
        super().__init__(f"broker error {code} (HTTP {status}): {self.message}")


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_uint(v: Any, max_val: int) -> bool:
    return _is_int(v) and 0 <= v <= max_val


def _is_id32(v: Any) -> bool:
    if not isinstance(v, list) or len(v) != 32:
        return False
    return all(_is_uint(x, 255) for x in v)


def _is_valid_ip(v: Any) -> bool:
    if not isinstance(v, str) or not v:
        return False
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def decode_device_id(value: str) -> list[int]:
    """Decode a canonical non-zero 56-character ndi: device ID to 32 bytes."""
    if not isinstance(value, str) or len(value) != 56 or not value.startswith("ndi:"):
        raise ValueError("invalid device ID")
    body = value[4:]
    if body != body.lower():
        raise ValueError("invalid device ID")
    try:
        padded = body.upper() + "=" * ((8 - len(body) % 8) % 8)
        raw = base64.b32decode(padded, casefold=False)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid device ID") from exc
    if len(raw) != 32 or all(b == 0 for b in raw):
        raise ValueError("invalid device ID")
    canonical = "ndi:" + base64.b32encode(raw).decode("ascii").rstrip("=").lower()
    if canonical != value:
        raise ValueError("non-canonical device ID")
    return list(raw)


def is_valid_device_id(value: Any) -> bool:
    """Return True if value is a canonical non-zero 56-character ndi: device ID."""
    if not isinstance(value, str):
        return False
    try:
        decode_device_id(value)
        return True
    except ValueError:
        return False


def _decode_base64_bytes(v: Any) -> bytes:
    if v is None or v == "":
        return b""
    if not isinstance(v, str):
        raise ValueError("base64 field must be string")
    try:
        raw = base64.b64decode(v, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid base64") from exc
    return raw


def _reject_unknown(obj: Any, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ValueError("expected JSON object")
    unknown = set(obj.keys()) - allowed
    if unknown:
        raise ValueError(f"unknown fields: {sorted(unknown)}")
    return obj


def valid_error_response(status: int, body: str) -> bool:
    """Validate an HTTP status + wire code body pair matching broker/fixtures_test.go."""
    if not _is_int(status) or not isinstance(body, str):
        return False
    for code in BROKER_ERROR_CODES:
        if body != code + "\n":
            continue
        if code == "STALE":
            return status == 503
        if code == "UNAVAILABLE":
            return status in (503, 502)
        if code == "LIMIT":
            return status in (413, 429)
        return status == 403
    return False


@dataclass(frozen=True)
class Summary:
    device_id: str
    incarnation: list[int]
    spki: list[int]
    address: str
    generation: int
    peers: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "incarnation": list(self.incarnation),
            "spki": list(self.spki),
            "address": self.address,
            "generation": self.generation,
            "peers": self.peers,
        }


@dataclass(frozen=True)
class ServiceRecord:
    node: list[int]
    name: str
    protocol: int
    port: int
    actions: list[str]
    class_level: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "Node": list(self.node),
            "Name": self.name,
            "Protocol": self.protocol,
            "Port": self.port,
            "Actions": list(self.actions),
            "Class": self.class_level,
        }


@dataclass(frozen=True)
class Discovery:
    device_id: str
    services: list[ServiceRecord]
    stale: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "services": [s.to_dict() for s in self.services],
            "stale": self.stale,
        }


@dataclass(frozen=True)
class ServiceRef:
    provider: list[int]
    name: str
    action: str
    port: int
    protocol: int
    class_level: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "Provider": list(self.provider),
            "Name": self.name,
            "Action": self.action,
            "Port": self.port,
            "Protocol": self.protocol,
            "Class": self.class_level,
        }


@dataclass(frozen=True)
class PeerIdentity:
    device: list[int]
    incarnation: list[int]
    spki: list[int]
    address: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "Device": list(self.device),
            "Incarnation": list(self.incarnation),
            "SPKI": list(self.spki),
            "Address": self.address,
        }


@dataclass(frozen=True)
class VerifiedService:
    ref: ServiceRef
    peer: PeerIdentity
    network: list[int]
    capability: list[int]
    grant: list[int]
    generation: int
    expires: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "Ref": self.ref.to_dict(),
            "Peer": self.peer.to_dict(),
            "Network": list(self.network),
            "Capability": list(self.capability),
            "Grant": list(self.grant),
            "Generation": self.generation,
            "Expires": self.expires,
        }


@dataclass(frozen=True)
class Call:
    service_name: str
    action: str
    consequence: int
    target_device_id: str = ""
    name: str = ""
    method: str = ""
    path: str = ""
    operation_id: str = ""
    content_type: str = ""
    body: bytes = b""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.target_device_id:
            out["target_device_id"] = self.target_device_id
        if self.name:
            out["name"] = self.name
        out["service_name"] = self.service_name
        out["action"] = self.action
        out["consequence"] = self.consequence
        if self.method:
            out["method"] = self.method
        if self.path:
            out["path"] = self.path
        if self.operation_id:
            out["operation_id"] = self.operation_id
        if self.content_type:
            out["content_type"] = self.content_type
        if self.body:
            out["body"] = base64.b64encode(self.body).decode("ascii")
        return out


@dataclass(frozen=True)
class Response:
    status: int
    headers: dict[str, list[str]]
    body: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "headers": {k: list(v) for k, v in self.headers.items()},
            "body": base64.b64encode(self.body).decode("ascii"),
        }


@dataclass(frozen=True)
class Status:
    active_stream: str
    generation: int
    last_update_unix: int
    cert_not_after_unix: int
    relay_connected: bool
    grant_expires_unix: int
    stale: bool


def parse_summary(obj: Any) -> Summary:
    d = _reject_unknown(obj, {"device_id", "incarnation", "spki", "address", "generation", "peers"})
    device_id = d.get("device_id", "")
    inc = d.get("incarnation", [0] * 32)
    spki = d.get("spki", [0] * 32)
    addr = d.get("address", "")
    gen = d.get("generation", 0)
    peers = d.get("peers", 0)
    if (
        not isinstance(device_id, str)
        or (device_id != "" and not is_valid_device_id(device_id))
        or not _is_id32(inc)
        or not _is_id32(spki)
        or (addr != "" and not _is_valid_ip(addr))
        or not _is_uint(gen, (1 << 64) - 1)
        or not _is_uint(peers, (1 << 63) - 1)
    ):
        raise ValueError("invalid identity summary")
    return Summary(device_id=device_id, incarnation=list(inc), spki=list(spki), address=addr, generation=gen, peers=peers)


def _parse_service_record(obj: Any) -> ServiceRecord:
    d = _reject_unknown(obj, {"Node", "Name", "Protocol", "Port", "Actions", "Class"})
    node = d.get("Node", [0] * 32)
    name = d.get("Name", "")
    proto = d.get("Protocol", 0)
    port = d.get("Port", 0)
    actions = d.get("Actions", [])
    cls = d.get("Class", 0)
    if (
        not _is_id32(node)
        or not isinstance(name, str)
        or not _is_uint(proto, 255)
        or not _is_uint(port, 65535)
        or not isinstance(actions, list)
        or not all(isinstance(a, str) for a in actions)
        or not _is_uint(cls, 255)
    ):
        raise ValueError("invalid service record")
    return ServiceRecord(node=list(node), name=name, protocol=proto, port=port, actions=list(actions), class_level=cls)


def parse_discovery(obj: Any) -> Discovery:
    d = _reject_unknown(obj, {"device_id", "services", "stale"})
    device_id = d.get("device_id", "")
    raw_services = d.get("services", [])
    stale = d.get("stale", False)
    if not isinstance(device_id, str) or not isinstance(stale, bool):
        raise ValueError("invalid discovery payload")
    if raw_services is None:
        services: list[ServiceRecord] = []
    elif isinstance(raw_services, list):
        services = [_parse_service_record(item) for item in raw_services]
    else:
        raise ValueError("services must be list")
    return Discovery(device_id=device_id, services=services, stale=stale)


def _parse_service_ref(obj: Any) -> ServiceRef:
    d = _reject_unknown(obj, {"Provider", "Name", "Action", "Port", "Protocol", "Class"})
    provider = d.get("Provider", [0] * 32)
    name = d.get("Name", "")
    action = d.get("Action", "")
    port = d.get("Port", 0)
    proto = d.get("Protocol", 0)
    cls = d.get("Class", 0)
    if (
        not _is_id32(provider)
        or not isinstance(name, str)
        or not isinstance(action, str)
        or not _is_uint(port, 65535)
        or not _is_uint(proto, 255)
        or not _is_uint(cls, 255)
    ):
        raise ValueError("invalid ServiceRef")
    return ServiceRef(provider=list(provider), name=name, action=action, port=port, protocol=proto, class_level=cls)


def validate_verify_payload(obj: Any) -> tuple[ServiceRef, bytes | None]:
    d = _reject_unknown(obj, {"Provider", "Name", "Action", "Port", "Protocol", "Class", "evidence"})
    ref_obj = {k: v for k, v in d.items() if k != "evidence"}
    ref = _parse_service_ref(ref_obj)
    ev: bytes | None = None
    if "evidence" in d and d["evidence"] is not None:
        ev = _decode_base64_bytes(d["evidence"])
        if len(ev) > MAX_WIRE:
            raise ValueError("evidence exceeds MaxWire")
    return ref, ev


def parse_verified_service(obj: Any) -> VerifiedService:
    d = _reject_unknown(obj, {"Ref", "Peer", "Network", "Capability", "Grant", "Generation", "Expires"})
    ref = _parse_service_ref(d.get("Ref", {}))
    peer_d = _reject_unknown(d.get("Peer", {}), {"Device", "Incarnation", "SPKI", "Address"})
    dev = peer_d.get("Device", [0] * 32)
    inc = peer_d.get("Incarnation", [0] * 32)
    spki = peer_d.get("SPKI", [0] * 32)
    addr = peer_d.get("Address", "")
    if not _is_id32(dev) or not _is_id32(inc) or not _is_id32(spki) or (addr != "" and not _is_valid_ip(addr)):
        raise ValueError("invalid PeerIdentity")
    peer = PeerIdentity(device=list(dev), incarnation=list(inc), spki=list(spki), address=addr)
    network = d.get("Network", [0] * 32)
    cap = d.get("Capability", [0] * 32)
    grant = d.get("Grant", [0] * 32)
    gen = d.get("Generation", 0)
    exp = d.get("Expires", 0)
    if (
        not _is_id32(network)
        or not _is_id32(cap)
        or not _is_id32(grant)
        or not _is_uint(gen, (1 << 64) - 1)
        or not _is_uint(exp, (1 << 64) - 1)
    ):
        raise ValueError("invalid VerifiedService")
    return VerifiedService(ref=ref, peer=peer, network=list(network), capability=list(cap), grant=list(grant), generation=gen, expires=exp)


def validate_call(op: Call) -> None:
    """Enforce exact client-side C1/C2 rules matching broker/broker.go."""
    if bool(op.name) == bool(op.target_device_id):
        raise ValueError("exactly one of name or target_device_id is required")
    if op.target_device_id and not is_valid_device_id(op.target_device_id):
        raise ValueError("invalid target_device_id")
    if not _SEGMENT_RE.match(op.service_name):
        raise ValueError("invalid service_name")
    if op.path:
        if len(op.path) > 256 or not op.path.startswith("/") or op.path.count("/") > 8:
            raise ValueError("invalid call path")
        for part in op.path[1:].split("/"):
            if not _SEGMENT_RE.match(part):
                raise ValueError("invalid call path segment")
    if op.consequence == 1:
        if (
            op.action != "read"
            or op.method not in ("", "GET")
            or len(op.body) != 0
            or op.operation_id != ""
            or op.content_type != ""
        ):
            raise ValueError("invalid C1 call")
        return
    if op.consequence == 2:
        if (
            op.method != "POST"
            or op.action == "read"
            or not _ACTION_TOKEN_RE.match(op.action)
            or not _OPERATION_ID_RE.match(op.operation_id)
            or len(op.body) > MAX_C2_BODY
            or op.content_type not in ("", "application/json")
        ):
            raise ValueError("invalid C2 call")
        return
    raise ValueError("consequence must be 1 or 2")


def validate_call_payload(obj: Any, expected_consequence: int | None = None) -> Call:
    d = _reject_unknown(
        obj,
        {
            "target_device_id",
            "name",
            "service_name",
            "action",
            "consequence",
            "method",
            "path",
            "operation_id",
            "content_type",
            "body",
        },
    )
    target = d.get("target_device_id", "")
    name = d.get("name", "")
    svc = d.get("service_name", "")
    action = d.get("action", "")
    consequence = d.get("consequence", 0)
    method = d.get("method", "")
    path = d.get("path", "")
    op_id = d.get("operation_id", "")
    ctype = d.get("content_type", "")
    body = _decode_base64_bytes(d.get("body", ""))
    if (
        not isinstance(target, str)
        or not isinstance(name, str)
        or not isinstance(svc, str)
        or not isinstance(action, str)
        or not _is_uint(consequence, 255)
        or not isinstance(method, str)
        or not isinstance(path, str)
        or not isinstance(op_id, str)
        or not isinstance(ctype, str)
    ):
        raise ValueError("invalid call field types")
    op = Call(
        target_device_id=target,
        name=name,
        service_name=svc,
        action=action,
        consequence=consequence,
        method=method,
        path=path,
        operation_id=op_id,
        content_type=ctype,
        body=body,
    )
    validate_call(op)
    if expected_consequence is not None and op.consequence != expected_consequence:
        raise ValueError("consequence class mismatch")
    return op


def parse_response(obj: Any) -> Response:
    d = _reject_unknown(obj, {"status", "headers", "body"})
    status = d.get("status", 0)
    raw_headers = d.get("headers", {})
    body = _decode_base64_bytes(d.get("body", ""))
    if not _is_int(status):
        raise ValueError("invalid response status")
    headers: dict[str, list[str]] = {}
    if raw_headers is not None:
        if not isinstance(raw_headers, dict):
            raise ValueError("headers must be object")
        for k, vals in raw_headers.items():
            if not isinstance(k, str) or not isinstance(vals, list) or not all(isinstance(x, str) for x in vals):
                raise ValueError("invalid header map")
            headers[k] = list(vals)
    return Response(status=status, headers=headers, body=body)


def parse_status(obj: Any) -> Status:
    d = _reject_unknown(
        obj,
        {
            "active_stream",
            "generation",
            "last_update_unix",
            "cert_not_after_unix",
            "relay_connected",
            "grant_expires_unix",
            "stale",
        },
    )
    active = d.get("active_stream", "")
    gen = d.get("generation", 0)
    last_upd = d.get("last_update_unix", 0)
    cert_exp = d.get("cert_not_after_unix", 0)
    relay_conn = d.get("relay_connected", False)
    grant_exp = d.get("grant_expires_unix", 0)
    stale = d.get("stale", False)
    if (
        not isinstance(active, str)
        or not _is_uint(gen, (1 << 64) - 1)
        or not _is_int(last_upd)
        or not _is_int(cert_exp)
        or not isinstance(relay_conn, bool)
        or not _is_uint(grant_exp, (1 << 64) - 1)
        or not isinstance(stale, bool)
    ):
        raise ValueError("invalid diagnostics status")
    return Status(
        active_stream=active,
        generation=gen,
        last_update_unix=last_upd,
        cert_not_after_unix=cert_exp,
        relay_connected=relay_conn,
        grant_expires_unix=grant_exp,
        stale=stale,
    )


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 35.0) -> None:
        super().__init__("broker", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class BrokerClient:
    """Thin Unix-socket client for ndx-netd /broker/v1/."""

    def __init__(self, socket_path: str, timeout: float = 35.0) -> None:
        if not socket_path:
            raise ValueError("socket_path is required")
        self.socket_path = socket_path
        self.timeout = timeout

    def _raw_request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = _UnixHTTPConnection(self.socket_path, timeout=self.timeout)
        try:
            req_headers = {"Accept-Encoding": "identity"}
            if headers:
                req_headers.update(headers)
            conn.request(method, PREFIX + path, body=body, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise BrokerError("LIMIT", 413, "broker response exceeded 2 MiB limit")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, raw
        finally:
            conn.close()

    def _decode_or_raise(self, status: int, raw: bytes) -> Any:
        if status != 200:
            text = raw[:64].decode("utf-8", errors="replace").strip()
            code = text if text in BROKER_ERROR_CODES else "DENIED"
            raise BrokerError(code, status, text or "broker rejected request")
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BrokerError("ENCODING", status, "invalid broker JSON response") from exc

    def _identity_with_nonce(self) -> tuple[Summary, str]:
        status, headers, raw = self._raw_request("GET", "identity")
        data = self._decode_or_raise(status, raw)
        nonce = headers.get(NONCE_HEADER.lower(), "")
        if not nonce:
            raise BrokerError("DENIED", status, "missing Ndx-Request-Id nonce header")
        return parse_summary(data), nonce

    def identity(self) -> Summary:
        summary, _ = self._identity_with_nonce()
        return summary

    def resolve(self, name: str) -> Discovery:
        status, _, raw = self._raw_request("GET", "resolve?name=" + quote(name, safe=""))
        return parse_discovery(self._decode_or_raise(status, raw))

    def verify(self, ref: ServiceRef, evidence: bytes | None = None) -> VerifiedService:
        payload = ref.to_dict()
        if evidence is not None:
            if len(evidence) == 0 or len(evidence) > MAX_WIRE:
                raise ValueError("evidence length out of bounds")
            payload["evidence"] = base64.b64encode(evidence).decode("ascii")
        validate_verify_payload(payload)
        _, nonce = self._identity_with_nonce()
        body = json.dumps(payload).encode("utf-8")
        status, _, raw = self._raw_request(
            "POST",
            "verify",
            body=body,
            headers={NONCE_HEADER: nonce, "Content-Type": "application/json"},
        )
        return parse_verified_service(self._decode_or_raise(status, raw))

    def call(self, op: Call) -> Response:
        validate_call(op)
        _, nonce = self._identity_with_nonce()
        body = json.dumps(op.to_dict()).encode("utf-8")
        status, _, raw = self._raw_request(
            "POST",
            "call",
            body=body,
            headers={NONCE_HEADER: nonce, "Content-Type": "application/json"},
        )
        return parse_response(self._decode_or_raise(status, raw))

    def diagnostics(self) -> Status:
        status, _, raw = self._raw_request("GET", "diagnostics")
        return parse_status(self._decode_or_raise(status, raw))
