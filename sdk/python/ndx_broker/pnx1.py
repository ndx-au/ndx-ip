# SPDX-License-Identifier: Apache-2.0
"""Pure-stdlib PNX1 frame decoder/encoder validator matching ingress/phc/codec.go."""

from __future__ import annotations

import json
import re
import struct
from typing import Any

from .client import is_valid_device_id


MAGIC = b"PNX1"
MAX_METADATA = 16 << 10
MAX_REQUEST = 256 << 10
MAX_RESPONSE = 1 << 20

_HEX_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_TOKEN_RE = re.compile(r"^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")
_OPERATION_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_PATH_RE = re.compile(r"^(/[A-Za-z0-9_-][A-Za-z0-9_.-]*){1,8}$")

_REQUEST_HEADERS = frozenset({"accept", "content-type", "if-none-match", "if-match", "x-request-id"})
_RESPONSE_HEADERS = frozenset(
    {"content-type", "etag", "cache-control", "retry-after", "x-request-id", "x-ndx-operation-id"}
)


class PNX1Error(ValueError):
    """Raised when a PNX1 frame violates wire format or metadata invariants."""


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_uint64(v: Any) -> bool:
    return _is_int(v) and 0 <= v <= (1 << 64) - 1


def _strict_json_loads(raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise PNX1Error("invalid UTF-8 in PNX1 metadata") from exc

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise PNX1Error(f"duplicate JSON key {k!r}")
            out[k] = v
        return out

    try:
        parsed = json.loads(text, object_pairs_hook=reject_duplicates)
    except json.JSONDecodeError as exc:
        raise PNX1Error("malformed JSON metadata") from exc
    if not isinstance(parsed, dict):
        raise PNX1Error("PNX1 metadata must be JSON object")
    return parsed


def _validate_headers(headers: Any, allowed: frozenset[str]) -> None:
    if not isinstance(headers, dict):
        raise PNX1Error("headers must be a non-null JSON object")
    for k, values in headers.items():
        if not isinstance(k, str) or k not in allowed:
            raise PNX1Error(f"disallowed header {k!r}")
        if not isinstance(values, list) or len(values) == 0:
            raise PNX1Error(f"header {k!r} must have non-empty value list")
        for val in values:
            if not isinstance(val, str):
                raise PNX1Error(f"header {k!r} value must be string")
            if val.strip() != val:
                raise PNX1Error(f"header {k!r} value has leading/trailing whitespace")
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
                raise PNX1Error(f"header {k!r} value contains control character")


def _validate_request_meta(meta: dict[str, Any]) -> int:
    expected_top = {"peer", "service", "request", "remaining_ms"}
    if set(meta.keys()) != expected_top:
        raise PNX1Error("invalid request metadata top-level keys")

    peer = meta["peer"]
    if not isinstance(peer, dict) or set(peer.keys()) != {
        "device_id",
        "incarnation_hex",
        "network_hex",
        "capability_hex",
        "grant_hex",
        "generation",
        "expires_at",
    }:
        raise PNX1Error("invalid peer metadata keys")

    if not is_valid_device_id(peer["device_id"]):
        raise PNX1Error("invalid peer.device_id")
    for hex_key in ("incarnation_hex", "network_hex", "capability_hex", "grant_hex"):
        val = peer[hex_key]
        if not isinstance(val, str) or not _HEX_ID_RE.match(val):
            raise PNX1Error(f"invalid peer.{hex_key}")
    gen = peer["generation"]
    if not isinstance(gen, str) or not gen.isdigit():
        raise PNX1Error("peer.generation must be unsigned decimal string")
    gen_int = int(gen)
    if gen_int > (1 << 64) - 1 or str(gen_int) != gen:
        raise PNX1Error("peer.generation out of range or non-canonical")
    expires_at = peer["expires_at"]
    if not _is_uint64(expires_at) or expires_at == 0:
        raise PNX1Error("invalid peer.expires_at")

    remaining_ms = meta["remaining_ms"]
    if not _is_uint64(remaining_ms) or remaining_ms == 0:
        raise PNX1Error("invalid remaining_ms")

    svc = meta["service"]
    if not isinstance(svc, dict) or set(svc.keys()) != {"name", "action", "consequence", "port", "protocol"}:
        raise PNX1Error("invalid service metadata keys")
    svc_name = svc["name"]
    svc_action = svc["action"]
    consequence = svc["consequence"]
    port = svc["port"]
    protocol = svc["protocol"]
    if (
        not isinstance(svc_name, str)
        or not _TOKEN_RE.match(svc_name)
        or not isinstance(svc_action, str)
        or not _TOKEN_RE.match(svc_action)
        or not _is_int(port)
        or not (1 <= port <= 65535)
        or not _is_int(protocol)
        or protocol != 6
        or not _is_int(consequence)
        or consequence not in (1, 2)
    ):
        raise PNX1Error("invalid service metadata values")
    if (consequence == 1 and svc_action != "read") or (consequence == 2 and svc_action == "read"):
        raise PNX1Error("service action does not match consequence class")

    req = meta["request"]
    if not isinstance(req, dict):
        raise PNX1Error("request metadata must be object")
    req_keys = set(req.keys())
    base_req_keys = {"method", "path", "query", "headers"}
    if consequence == 1:
        if req_keys != base_req_keys:
            raise PNX1Error("C1 request must not include operation_id or unknown keys")
    else:
        if req_keys != (base_req_keys | {"operation_id"}):
            raise PNX1Error("C2 request must include operation_id and exact keys")

    method = req["method"]
    path = req["path"]
    query = req["query"]
    if (
        not isinstance(method, str)
        or not isinstance(path, str)
        or len(path) > 256
        or not _PATH_RE.match(path)
        or not isinstance(query, str)
        or query != ""
    ):
        raise PNX1Error("invalid request method/path/query")
    _validate_headers(req["headers"], _REQUEST_HEADERS)

    if consequence == 1:
        if method != "GET":
            raise PNX1Error("C1 request requires GET")
        return 0
    op_id = req["operation_id"]
    if method != "POST" or not isinstance(op_id, str) or not _OPERATION_RE.match(op_id):
        raise PNX1Error("C2 request requires POST and valid operation_id")
    return MAX_REQUEST


def _validate_response_meta(meta: dict[str, Any]) -> int:
    if set(meta.keys()) != {"status", "headers"}:
        raise PNX1Error("invalid response metadata keys")
    status = meta["status"]
    if not _is_int(status) or status < 200 or status > 599 or status // 100 == 3:
        raise PNX1Error("invalid response HTTP status")
    _validate_headers(meta["headers"], _RESPONSE_HEADERS)
    if status in (204, 205):
        return 0
    return MAX_RESPONSE


def _decode_frame(frame: bytes, is_request: bool) -> tuple[dict[str, Any], bytes]:
    if not isinstance(frame, (bytes, bytearray)) or len(frame) < 8:
        raise PNX1Error("truncated PNX1 header")
    if frame[:4] != MAGIC:
        raise PNX1Error("invalid PNX1 magic")
    (meta_len,) = struct.unpack(">I", frame[4:8])
    if meta_len == 0 or meta_len > MAX_METADATA:
        raise PNX1Error("metadata length out of bounds")
    meta_end = 8 + meta_len
    if len(frame) < meta_end + 8:
        raise PNX1Error("truncated PNX1 metadata or body length")
    raw_meta = bytes(frame[8:meta_end])
    meta = _strict_json_loads(raw_meta)
    limit = _validate_request_meta(meta) if is_request else _validate_response_meta(meta)
    (body_len,) = struct.unpack(">Q", frame[meta_end : meta_end + 8])
    if body_len > limit:
        raise PNX1Error("body length exceeds PNX1 limit")
    body_start = meta_end + 8
    body_end = body_start + body_len
    if len(frame) != body_end:
        raise PNX1Error("truncated or trailing PNX1 body bytes")
    return meta, bytes(frame[body_start:body_end])


def _encode_frame(meta: dict[str, Any], body: bytes, is_request: bool) -> bytes:
    limit = _validate_request_meta(meta) if is_request else _validate_response_meta(meta)
    if not isinstance(body, (bytes, bytearray)) or len(body) > limit:
        raise PNX1Error("body exceeds PNX1 limit")
    raw_meta = json.dumps(meta, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    if len(raw_meta) == 0 or len(raw_meta) > MAX_METADATA:
        raise PNX1Error("encoded metadata exceeds PNX1 limit")
    return MAGIC + struct.pack(">I", len(raw_meta)) + raw_meta + struct.pack(">Q", len(body)) + bytes(body)


def decode_request(frame: bytes) -> tuple[dict[str, Any], bytes]:
    return _decode_frame(frame, is_request=True)


def decode_response(frame: bytes) -> tuple[dict[str, Any], bytes]:
    return _decode_frame(frame, is_request=False)


def encode_request(meta: dict[str, Any], body: bytes = b"") -> bytes:
    return _encode_frame(meta, body, is_request=True)


def encode_response(meta: dict[str, Any], body: bytes = b"") -> bytes:
    return _encode_frame(meta, body, is_request=False)
