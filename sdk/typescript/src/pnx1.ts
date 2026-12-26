// SPDX-License-Identifier: Apache-2.0
// Pure-stdlib PNX1 frame codec and validator matching ingress/phc/codec.go.

import { Buffer } from "node:buffer";
import { isValidDeviceID } from "./client.ts";

export const MAGIC = Buffer.from("PNX1", "ascii");
export const MAX_METADATA = 16 << 10;
export const MAX_REQUEST = 256 << 10;
export const MAX_RESPONSE = 1 << 20;

const HEX_ID_RE = /^[0-9a-f]{64}$/;
const TOKEN_RE = /^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/;
const OPERATION_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const PATH_RE = /^(\/[A-Za-z0-9_-][A-Za-z0-9_.-]*){1,8}$/;
const UINT64_MAX = (1n << 64n) - 1n;

const REQUEST_HEADERS = new Set(["accept", "content-type", "if-none-match", "if-match", "x-request-id"]);
const RESPONSE_HEADERS = new Set([
  "content-type",
  "etag",
  "cache-control",
  "retry-after",
  "x-request-id",
  "x-ndx-operation-id",
]);

export class PNX1Error extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PNX1Error";
  }
}

export type PNX1Headers = Record<string, string[]>;

export interface PNX1Peer {
  device_id: string;
  incarnation_hex: string;
  network_hex: string;
  capability_hex: string;
  grant_hex: string;
  generation: string;
  expires_at: number;
}

export interface PNX1Service {
  name: string;
  action: string;
  consequence: number;
  port: number;
  protocol: number;
}

export interface PNX1Request {
  method: string;
  path: string;
  query: string;
  operation_id?: string;
  headers: PNX1Headers;
}

export interface PNX1RequestMeta {
  peer: PNX1Peer;
  service: PNX1Service;
  request: PNX1Request;
  remaining_ms: number;
}

export interface PNX1ResponseMeta {
  status: number;
  headers: PNX1Headers;
}

// Strict JSON parser rejecting duplicate object keys at any nesting depth.
function parseStrictJSON(text: string): unknown {
  let i = 0;
  const len = text.length;

  function skipWS(): void {
    while (i < len && (text[i] === " " || text[i] === "\t" || text[i] === "\r" || text[i] === "\n")) {
      i++;
    }
  }

  function parseString(): string {
    if (text[i] !== '"') {
      throw new PNX1Error("expected JSON string");
    }
    const start = i;
    i++;
    while (i < len) {
      const ch = text[i];
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === '"') {
        i++;
        try {
          return JSON.parse(text.slice(start, i)) as string;
        } catch {
          throw new PNX1Error("malformed JSON string");
        }
      }
      if (ch.charCodeAt(0) < 0x20) {
        throw new PNX1Error("unescaped control char in JSON string");
      }
      i++;
    }
    throw new PNX1Error("unterminated JSON string");
  }

  function parseValue(): unknown {
    skipWS();
    if (i >= len) {
      throw new PNX1Error("unexpected end of JSON");
    }
    const ch = text[i];
    if (ch === "{") {
      i++;
      const out: Record<string, unknown> = {};
      skipWS();
      if (text[i] === "}") {
        i++;
        return out;
      }
      while (true) {
        skipWS();
        const key = parseString();
        if (Object.prototype.hasOwnProperty.call(out, key)) {
          throw new PNX1Error(`duplicate JSON key: ${key}`);
        }
        skipWS();
        if (text[i] !== ":") {
          throw new PNX1Error("expected ':'");
        }
        i++;
        out[key] = parseValue();
        skipWS();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "}") {
          i++;
          return out;
        }
        throw new PNX1Error("expected ',' or '}'");
      }
    }
    if (ch === "[") {
      i++;
      const arr: unknown[] = [];
      skipWS();
      if (text[i] === "]") {
        i++;
        return arr;
      }
      while (true) {
        arr.push(parseValue());
        skipWS();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "]") {
          i++;
          return arr;
        }
        throw new PNX1Error("expected ',' or ']'");
      }
    }
    if (ch === '"') {
      return parseString();
    }
    const rest = text.slice(i);
    if (rest.startsWith("true")) {
      i += 4;
      return true;
    }
    if (rest.startsWith("false")) {
      i += 5;
      return false;
    }
    if (rest.startsWith("null")) {
      i += 4;
      return null;
    }
    const numMatch = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(rest);
    if (numMatch) {
      i += numMatch[0].length;
      return Number(numMatch[0]);
    }
    throw new PNX1Error("unexpected JSON token");
  }

  const val = parseValue();
  skipWS();
  if (i !== len) {
    throw new PNX1Error("trailing JSON tokens");
  }
  return val;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function hasExactKeys(obj: Record<string, unknown>, expected: string[]): boolean {
  const keys = Object.keys(obj);
  if (keys.length !== expected.length) {
    return false;
  }
  const set = new Set(expected);
  return keys.every((k) => set.has(k));
}

function validateHeaders(raw: unknown, allowed: Set<string>): PNX1Headers {
  if (!isPlainObject(raw)) {
    throw new PNX1Error("headers must be a non-null JSON object");
  }
  const out: PNX1Headers = {};
  for (const [k, vals] of Object.entries(raw)) {
    if (!allowed.has(k)) {
      throw new PNX1Error(`disallowed header: ${k}`);
    }
    if (!Array.isArray(vals) || vals.length === 0) {
      throw new PNX1Error(`header ${k} must have non-empty array`);
    }
    const clean: string[] = [];
    for (const v of vals) {
      if (typeof v !== "string") {
        throw new PNX1Error(`header ${k} value must be string`);
      }
      if (v.trim() !== v) {
        throw new PNX1Error(`header ${k} value has surrounding whitespace`);
      }
      for (let idx = 0; idx < v.length; idx++) {
        const code = v.charCodeAt(idx);
        if (code < 32 || code === 127) {
          throw new PNX1Error(`header ${k} value contains control character`);
        }
      }
      clean.push(v);
    }
    out[k] = clean;
  }
  return out;
}

function validateRequestMeta(raw: unknown): { meta: PNX1RequestMeta; limit: number } {
  if (!isPlainObject(raw) || !hasExactKeys(raw, ["peer", "service", "request", "remaining_ms"])) {
    throw new PNX1Error("invalid request metadata keys");
  }
  const peer = raw.peer;
  if (
    !isPlainObject(peer) ||
    !hasExactKeys(peer, [
      "device_id",
      "incarnation_hex",
      "network_hex",
      "capability_hex",
      "grant_hex",
      "generation",
      "expires_at",
    ])
  ) {
    throw new PNX1Error("invalid peer metadata keys");
  }
  if (!isValidDeviceID(peer.device_id)) {
    throw new PNX1Error("invalid peer.device_id");
  }
  for (const k of ["incarnation_hex", "network_hex", "capability_hex", "grant_hex"] as const) {
    if (typeof peer[k] !== "string" || !HEX_ID_RE.test(peer[k])) {
      throw new PNX1Error(`invalid peer.${k}`);
    }
  }
  if (typeof peer.generation !== "string" || !/^[0-9]+$/.test(peer.generation)) {
    throw new PNX1Error("peer.generation must be unsigned decimal string");
  }
  const genBig = BigInt(peer.generation);
  if (genBig > UINT64_MAX || genBig.toString(10) !== peer.generation) {
    throw new PNX1Error("peer.generation overflow or non-canonical");
  }
  if (typeof peer.expires_at !== "number" || !Number.isInteger(peer.expires_at) || peer.expires_at <= 0) {
    throw new PNX1Error("invalid peer.expires_at");
  }
  if (typeof raw.remaining_ms !== "number" || !Number.isInteger(raw.remaining_ms) || raw.remaining_ms <= 0) {
    throw new PNX1Error("invalid remaining_ms");
  }

  const svc = raw.service;
  if (!isPlainObject(svc) || !hasExactKeys(svc, ["name", "action", "consequence", "port", "protocol"])) {
    throw new PNX1Error("invalid service metadata keys");
  }
  if (
    typeof svc.name !== "string" ||
    !TOKEN_RE.test(svc.name) ||
    typeof svc.action !== "string" ||
    !TOKEN_RE.test(svc.action) ||
    typeof svc.port !== "number" ||
    !Number.isInteger(svc.port) ||
    svc.port < 1 ||
    svc.port > 65535 ||
    svc.protocol !== 6 ||
    (svc.consequence !== 1 && svc.consequence !== 2)
  ) {
    throw new PNX1Error("invalid service metadata");
  }
  if ((svc.consequence === 1 && svc.action !== "read") || (svc.consequence === 2 && svc.action === "read")) {
    throw new PNX1Error("service action/consequence mismatch");
  }

  const req = raw.request;
  if (!isPlainObject(req)) {
    throw new PNX1Error("request metadata must be object");
  }
  const expectedReqKeys =
    svc.consequence === 1
      ? ["method", "path", "query", "headers"]
      : ["method", "path", "query", "operation_id", "headers"];
  if (!hasExactKeys(req, expectedReqKeys)) {
    throw new PNX1Error("invalid request keys for consequence class");
  }
  if (
    typeof req.method !== "string" ||
    typeof req.path !== "string" ||
    req.path.length > 256 ||
    !PATH_RE.test(req.path) ||
    req.query !== ""
  ) {
    throw new PNX1Error("invalid request method/path/query");
  }
  const headers = validateHeaders(req.headers, REQUEST_HEADERS);

  let limit: number;
  if (svc.consequence === 1) {
    if (req.method !== "GET") {
      throw new PNX1Error("C1 requires GET");
    }
    limit = 0;
  } else {
    if (req.method !== "POST" || typeof req.operation_id !== "string" || !OPERATION_RE.test(req.operation_id)) {
      throw new PNX1Error("C2 requires POST and valid operation_id");
    }
    limit = MAX_REQUEST;
  }

  const meta: PNX1RequestMeta = {
    peer: {
      device_id: peer.device_id,
      incarnation_hex: peer.incarnation_hex as string,
      network_hex: peer.network_hex as string,
      capability_hex: peer.capability_hex as string,
      grant_hex: peer.grant_hex as string,
      generation: peer.generation,
      expires_at: peer.expires_at,
    },
    service: {
      name: svc.name,
      action: svc.action,
      consequence: svc.consequence,
      port: svc.port,
      protocol: svc.protocol,
    },
    request: {
      method: req.method,
      path: req.path,
      query: req.query,
      ...(svc.consequence === 2 ? { operation_id: req.operation_id as string } : {}),
      headers,
    },
    remaining_ms: raw.remaining_ms,
  };
  return { meta, limit };
}

function validateResponseMeta(raw: unknown): { meta: PNX1ResponseMeta; limit: number } {
  if (!isPlainObject(raw) || !hasExactKeys(raw, ["status", "headers"])) {
    throw new PNX1Error("invalid response metadata keys");
  }
  const status = raw.status;
  if (
    typeof status !== "number" ||
    !Number.isInteger(status) ||
    status < 200 ||
    status > 599 ||
    Math.floor(status / 100) === 3
  ) {
    throw new PNX1Error("invalid response status");
  }
  const headers = validateHeaders(raw.headers, RESPONSE_HEADERS);
  const limit = status === 204 || status === 205 ? 0 : MAX_RESPONSE;
  return { meta: { status, headers }, limit };
}

const utf8Fatal = new TextDecoder("utf-8", { fatal: true });

function decodeMetadataAndBody(frame: Uint8Array): { parsed: unknown; bodyLen: bigint; bodyStart: number } {
  const buf = Buffer.from(frame);
  if (buf.length < 8) {
    throw new PNX1Error("truncated PNX1 header");
  }
  if (!buf.subarray(0, 4).equals(MAGIC)) {
    throw new PNX1Error("invalid PNX1 magic");
  }
  const metaLen = buf.readUInt32BE(4);
  if (metaLen === 0 || metaLen > MAX_METADATA) {
    throw new PNX1Error("metadata length out of bounds");
  }
  const metaEnd = 8 + metaLen;
  if (buf.length < metaEnd + 8) {
    throw new PNX1Error("truncated PNX1 metadata");
  }
  let text: string;
  try {
    text = utf8Fatal.decode(buf.subarray(8, metaEnd));
  } catch {
    throw new PNX1Error("invalid UTF-8 in metadata");
  }
  const parsed = parseStrictJSON(text);
  const bodyLen = buf.readBigUInt64BE(metaEnd);
  return { parsed, bodyLen, bodyStart: metaEnd + 8 };
}

export function decodeRequest(frame: Uint8Array): { meta: PNX1RequestMeta; body: Buffer } {
  const buf = Buffer.from(frame);
  const { parsed, bodyLen, bodyStart } = decodeMetadataAndBody(buf);
  const { meta, limit } = validateRequestMeta(parsed);
  if (bodyLen > BigInt(limit)) {
    throw new PNX1Error("request body length exceeds limit");
  }
  const end = bodyStart + Number(bodyLen);
  if (buf.length !== end) {
    throw new PNX1Error("truncated or trailing request bytes");
  }
  return { meta, body: Buffer.from(buf.subarray(bodyStart, end)) };
}

export function decodeResponse(frame: Uint8Array): { meta: PNX1ResponseMeta; body: Buffer } {
  const buf = Buffer.from(frame);
  const { parsed, bodyLen, bodyStart } = decodeMetadataAndBody(buf);
  const { meta, limit } = validateResponseMeta(parsed);
  if (bodyLen > BigInt(limit)) {
    throw new PNX1Error("response body length exceeds limit");
  }
  const end = bodyStart + Number(bodyLen);
  if (buf.length !== end) {
    throw new PNX1Error("truncated or trailing response bytes");
  }
  return { meta, body: Buffer.from(buf.subarray(bodyStart, end)) };
}

function encodeFrame(meta: unknown, body: Uint8Array, limit: number): Buffer {
  const bodyBuf = Buffer.from(body);
  if (bodyBuf.length > limit) {
    throw new PNX1Error("body exceeds PNX1 limit");
  }
  const metaBuf = Buffer.from(JSON.stringify(meta), "utf8");
  if (metaBuf.length === 0 || metaBuf.length > MAX_METADATA) {
    throw new PNX1Error("metadata exceeds PNX1 limit");
  }
  const header = Buffer.alloc(8);
  MAGIC.copy(header, 0);
  header.writeUInt32BE(metaBuf.length, 4);
  const lenBuf = Buffer.alloc(8);
  lenBuf.writeBigUInt64BE(BigInt(bodyBuf.length), 0);
  return Buffer.concat([header, metaBuf, lenBuf, bodyBuf]);
}

export function encodeRequest(meta: PNX1RequestMeta, body: Uint8Array = Buffer.alloc(0)): Buffer {
  const { meta: clean, limit } = validateRequestMeta(meta);
  return encodeFrame(clean, body, limit);
}

export function encodeResponse(meta: PNX1ResponseMeta, body: Uint8Array = Buffer.alloc(0)): Buffer {
  const { meta: clean, limit } = validateResponseMeta(meta);
  return encodeFrame(clean, body, limit);
}
