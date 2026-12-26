// SPDX-License-Identifier: Apache-2.0
// Zero-dependency /broker/v1/ Unix-socket client matching broker/broker.go.

import { Buffer } from "node:buffer";
import http from "node:http";
import { isIP } from "node:net";

export const PREFIX = "/broker/v1/";
export const NONCE_HEADER = "Ndx-Request-Id";
export const MAX_BODY = 1 << 20;
export const MAX_RESPONSE_BYTES = 2 * MAX_BODY;
export const MAX_C2_BODY = 256 << 10;
export const MAX_WIRE = 1 << 20;

export const BROKER_ERROR_CODES = [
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
] as const;

export type BrokerErrorCode = (typeof BROKER_ERROR_CODES)[number];

const SEGMENT_RE = /^[A-Za-z0-9_-][A-Za-z0-9_.-]*$/;
const OPERATION_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const ACTION_TOKEN_RE = /^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/;
const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export class BrokerError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, status: number, message?: string) {
    super(`broker error ${code} (HTTP ${status}): ${message || code}`);
    this.name = "BrokerError";
    this.code = code;
    this.status = status;
  }
}

export interface Summary {
  device_id: string;
  incarnation: number[];
  spki: number[];
  address: string;
  generation: number;
  peers: number;
}

export interface ServiceRecord {
  Node: number[];
  Name: string;
  Protocol: number;
  Port: number;
  Actions: string[];
  Class: number;
}

export interface Discovery {
  device_id: string;
  services: ServiceRecord[];
  stale: boolean;
}

export interface ServiceRef {
  Provider: number[];
  Name: string;
  Action: string;
  Port: number;
  Protocol: number;
  Class: number;
}

export interface PeerIdentity {
  Device: number[];
  Incarnation: number[];
  SPKI: number[];
  Address: string;
}

export interface VerifiedService {
  Ref: ServiceRef;
  Peer: PeerIdentity;
  Network: number[];
  Capability: number[];
  Grant: number[];
  Generation: number;
  Expires: number;
}

export interface CallRequest {
  target_device_id?: string;
  name?: string;
  service_name: string;
  action: string;
  consequence: number;
  method?: string;
  path?: string;
  operation_id?: string;
  content_type?: string;
  body?: Uint8Array | string;
}

export interface ResponsePayload {
  status: number;
  headers: Record<string, string[]>;
  body: Buffer;
}

export interface Status {
  active_stream: string;
  generation: number;
  last_update_unix: number;
  cert_not_after_unix: number;
  relay_connected: boolean;
  grant_expires_unix: number;
  stale: boolean;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function rejectUnknown(v: unknown, allowed: Set<string>): Record<string, unknown> {
  if (!isPlainObject(v)) {
    throw new Error("expected JSON object");
  }
  for (const key of Object.keys(v)) {
    if (!allowed.has(key)) {
      throw new Error(`unknown field: ${key}`);
    }
  }
  return v;
}

function isUint(v: unknown, max: number): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= max;
}

function isID32(v: unknown): v is number[] {
  if (!Array.isArray(v) || v.length !== 32) {
    return false;
  }
  for (const x of v) {
    if (!isUint(x, 255)) {
      return false;
    }
  }
  return true;
}

function base32EncodeNoPad(bytes: Uint8Array): string {
  let out = "";
  let bits = 0;
  let value = 0;
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

function base32DecodeNoPad(text: string): Uint8Array | null {
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < text.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(text[i]);
    if (idx < 0) {
      return null;
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (bits >= 5 || (value & ((1 << bits) - 1)) !== 0) {
    return null;
  }
  return Uint8Array.from(out);
}

export function decodeDeviceID(value: string): number[] {
  if (typeof value !== "string" || value.length !== 56 || !value.startsWith("ndi:")) {
    throw new Error("invalid device ID");
  }
  const body = value.slice(4);
  if (body !== body.toLowerCase()) {
    throw new Error("invalid device ID");
  }
  const raw = base32DecodeNoPad(body.toUpperCase());
  if (!raw || raw.length !== 32) {
    throw new Error("invalid device ID");
  }
  let allZero = true;
  for (const b of raw) {
    if (b !== 0) {
      allZero = false;
      break;
    }
  }
  if (allZero || "ndi:" + base32EncodeNoPad(raw).toLowerCase() !== value) {
    throw new Error("non-canonical device ID");
  }
  return Array.from(raw);
}

export function isValidDeviceID(value: unknown): value is string {
  if (typeof value !== "string") {
    return false;
  }
  try {
    decodeDeviceID(value);
    return true;
  } catch {
    return false;
  }
}

export function decodeStrictBase64(v: unknown): Buffer {
  if (v === undefined || v === null || v === "") {
    return Buffer.alloc(0);
  }
  if (typeof v !== "string" || !BASE64_RE.test(v)) {
    throw new Error("invalid base64");
  }
  const buf = Buffer.from(v, "base64");
  if (buf.toString("base64") !== v) {
    throw new Error("non-canonical base64");
  }
  return buf;
}

export function validErrorResponse(status: unknown, body: unknown): boolean {
  if (typeof status !== "number" || !Number.isInteger(status) || typeof body !== "string") {
    return false;
  }
  for (const code of BROKER_ERROR_CODES) {
    if (body !== `${code}\n`) {
      continue;
    }
    if (code === "STALE") {
      return status === 503;
    }
    if (code === "UNAVAILABLE") {
      return status === 503 || status === 502;
    }
    if (code === "LIMIT") {
      return status === 413 || status === 429;
    }
    return status === 403;
  }
  return false;
}

export function parseSummary(obj: unknown): Summary {
  const d = rejectUnknown(obj, new Set(["device_id", "incarnation", "spki", "address", "generation", "peers"]));
  const device_id = d.device_id ?? "";
  const incarnation = d.incarnation ?? new Array<number>(32).fill(0);
  const spki = d.spki ?? new Array<number>(32).fill(0);
  const address = d.address ?? "";
  const generation = d.generation ?? 0;
  const peers = d.peers ?? 0;
  if (
    typeof device_id !== "string" ||
    (device_id !== "" && !isValidDeviceID(device_id)) ||
    !isID32(incarnation) ||
    !isID32(spki) ||
    typeof address !== "string" ||
    (address !== "" && isIP(address) === 0) ||
    !isUint(generation, Number.MAX_SAFE_INTEGER) ||
    !isUint(peers, Number.MAX_SAFE_INTEGER)
  ) {
    throw new Error("invalid identity summary");
  }
  return {
    device_id,
    incarnation: [...incarnation],
    spki: [...spki],
    address,
    generation,
    peers,
  };
}

function parseServiceRecord(obj: unknown): ServiceRecord {
  const d = rejectUnknown(obj, new Set(["Node", "Name", "Protocol", "Port", "Actions", "Class"]));
  const Node = d.Node ?? new Array<number>(32).fill(0);
  const Name = d.Name ?? "";
  const Protocol = d.Protocol ?? 0;
  const Port = d.Port ?? 0;
  const Actions = d.Actions ?? [];
  const Class = d.Class ?? 0;
  if (
    !isID32(Node) ||
    typeof Name !== "string" ||
    !isUint(Protocol, 255) ||
    !isUint(Port, 65535) ||
    !Array.isArray(Actions) ||
    !Actions.every((a) => typeof a === "string") ||
    !isUint(Class, 255)
  ) {
    throw new Error("invalid ServiceRecord");
  }
  return { Node: [...Node], Name, Protocol, Port, Actions: [...Actions], Class };
}

export function parseDiscovery(obj: unknown): Discovery {
  const d = rejectUnknown(obj, new Set(["device_id", "services", "stale"]));
  const device_id = d.device_id ?? "";
  const rawServices = d.services ?? [];
  const stale = d.stale ?? false;
  if (typeof device_id !== "string" || typeof stale !== "boolean") {
    throw new Error("invalid Discovery");
  }
  let services: ServiceRecord[];
  if (rawServices === null) {
    services = [];
  } else if (Array.isArray(rawServices)) {
    services = rawServices.map(parseServiceRecord);
  } else {
    throw new Error("services must be array");
  }
  return { device_id, services, stale };
}

function parseServiceRef(obj: unknown): ServiceRef {
  const d = rejectUnknown(obj, new Set(["Provider", "Name", "Action", "Port", "Protocol", "Class"]));
  const Provider = d.Provider ?? new Array<number>(32).fill(0);
  const Name = d.Name ?? "";
  const Action = d.Action ?? "";
  const Port = d.Port ?? 0;
  const Protocol = d.Protocol ?? 0;
  const Class = d.Class ?? 0;
  if (
    !isID32(Provider) ||
    typeof Name !== "string" ||
    typeof Action !== "string" ||
    !isUint(Port, 65535) ||
    !isUint(Protocol, 255) ||
    !isUint(Class, 255)
  ) {
    throw new Error("invalid ServiceRef");
  }
  return { Provider: [...Provider], Name, Action, Port, Protocol, Class };
}

export function validateVerifyPayload(obj: unknown): { ref: ServiceRef; evidence?: Buffer } {
  const d = rejectUnknown(obj, new Set(["Provider", "Name", "Action", "Port", "Protocol", "Class", "evidence"]));
  const refObj: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(d)) {
    if (k !== "evidence") {
      refObj[k] = v;
    }
  }
  const ref = parseServiceRef(refObj);
  if (d.evidence !== undefined && d.evidence !== null) {
    const evidence = decodeStrictBase64(d.evidence);
    if (evidence.length > MAX_WIRE) {
      throw new Error("evidence exceeds MaxWire");
    }
    return { ref, evidence };
  }
  return { ref };
}

export function parseVerifiedService(obj: unknown): VerifiedService {
  const d = rejectUnknown(obj, new Set(["Ref", "Peer", "Network", "Capability", "Grant", "Generation", "Expires"]));
  const Ref = parseServiceRef(d.Ref ?? {});
  const peerObj = rejectUnknown(d.Peer ?? {}, new Set(["Device", "Incarnation", "SPKI", "Address"]));
  const Device = peerObj.Device ?? new Array<number>(32).fill(0);
  const Incarnation = peerObj.Incarnation ?? new Array<number>(32).fill(0);
  const SPKI = peerObj.SPKI ?? new Array<number>(32).fill(0);
  const Address = peerObj.Address ?? "";
  if (
    !isID32(Device) ||
    !isID32(Incarnation) ||
    !isID32(SPKI) ||
    typeof Address !== "string" ||
    (Address !== "" && isIP(Address) === 0)
  ) {
    throw new Error("invalid PeerIdentity");
  }
  const Network = d.Network ?? new Array<number>(32).fill(0);
  const Capability = d.Capability ?? new Array<number>(32).fill(0);
  const Grant = d.Grant ?? new Array<number>(32).fill(0);
  const Generation = d.Generation ?? 0;
  const Expires = d.Expires ?? 0;
  if (
    !isID32(Network) ||
    !isID32(Capability) ||
    !isID32(Grant) ||
    !isUint(Generation, Number.MAX_SAFE_INTEGER) ||
    !isUint(Expires, Number.MAX_SAFE_INTEGER)
  ) {
    throw new Error("invalid VerifiedService");
  }
  return {
    Ref,
    Peer: { Device: [...Device], Incarnation: [...Incarnation], SPKI: [...SPKI], Address },
    Network: [...Network],
    Capability: [...Capability],
    Grant: [...Grant],
    Generation,
    Expires,
  };
}

export function validateCall(op: CallRequest): Record<string, unknown> {
  const name = op.name ?? "";
  const target = op.target_device_id ?? "";
  if (Boolean(name) === Boolean(target)) {
    throw new Error("exactly one of name or target_device_id is required");
  }
  if (target && !isValidDeviceID(target)) {
    throw new Error("invalid target_device_id");
  }
  if (typeof op.service_name !== "string" || !SEGMENT_RE.test(op.service_name)) {
    throw new Error("invalid service_name");
  }
  const path = op.path ?? "";
  if (path !== "") {
    if (path.length > 256 || !path.startsWith("/") || path.split("/").length - 1 > 8) {
      throw new Error("invalid call path");
    }
    for (const seg of path.slice(1).split("/")) {
      if (!SEGMENT_RE.test(seg)) {
        throw new Error("invalid call path segment");
      }
    }
  }
  const method = op.method ?? "";
  const operationId = op.operation_id ?? "";
  const contentType = op.content_type ?? "";
  let bodyBuf: Buffer;
  if (op.body === undefined) {
    bodyBuf = Buffer.alloc(0);
  } else if (typeof op.body === "string") {
    bodyBuf = decodeStrictBase64(op.body);
  } else {
    bodyBuf = Buffer.from(op.body);
  }

  if (op.consequence === 1) {
    if (
      op.action !== "read" ||
      (method !== "" && method !== "GET") ||
      bodyBuf.length !== 0 ||
      operationId !== "" ||
      contentType !== ""
    ) {
      throw new Error("invalid C1 call");
    }
  } else if (op.consequence === 2) {
    if (
      method !== "POST" ||
      op.action === "read" ||
      !ACTION_TOKEN_RE.test(op.action) ||
      !OPERATION_ID_RE.test(operationId) ||
      bodyBuf.length > MAX_C2_BODY ||
      (contentType !== "" && contentType !== "application/json")
    ) {
      throw new Error("invalid C2 call");
    }
  } else {
    throw new Error("consequence must be 1 or 2");
  }

  const wire: Record<string, unknown> = {};
  if (target) wire.target_device_id = target;
  if (name) wire.name = name;
  wire.service_name = op.service_name;
  wire.action = op.action;
  wire.consequence = op.consequence;
  if (method) wire.method = method;
  if (path) wire.path = path;
  if (operationId) wire.operation_id = operationId;
  if (contentType) wire.content_type = contentType;
  if (bodyBuf.length > 0) wire.body = bodyBuf.toString("base64");
  return wire;
}

export function validateCallPayload(obj: unknown, expectedConsequence?: number): Record<string, unknown> {
  const d = rejectUnknown(
    obj,
    new Set([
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
    ]),
  );
  const strOrEmpty = (v: unknown): string => {
    if (v === undefined) return "";
    if (typeof v !== "string") throw new Error("expected string field");
    return v;
  };
  const consequence = d.consequence ?? 0;
  if (!isUint(consequence, 255)) {
    throw new Error("invalid consequence");
  }
  const op: CallRequest = {
    target_device_id: strOrEmpty(d.target_device_id),
    name: strOrEmpty(d.name),
    service_name: strOrEmpty(d.service_name),
    action: strOrEmpty(d.action),
    consequence,
    method: strOrEmpty(d.method),
    path: strOrEmpty(d.path),
    operation_id: strOrEmpty(d.operation_id),
    content_type: strOrEmpty(d.content_type),
    body: d.body !== undefined ? decodeStrictBase64(d.body) : undefined,
  };
  const wire = validateCall(op);
  if (expectedConsequence !== undefined && consequence !== expectedConsequence) {
    throw new Error("consequence mismatch");
  }
  return wire;
}

export function parseResponse(obj: unknown): ResponsePayload {
  const d = rejectUnknown(obj, new Set(["status", "headers", "body"]));
  const status = d.status ?? 0;
  if (typeof status !== "number" || !Number.isInteger(status)) {
    throw new Error("invalid response status");
  }
  const headers: Record<string, string[]> = {};
  if (d.headers !== undefined && d.headers !== null) {
    if (!isPlainObject(d.headers)) {
      throw new Error("headers must be object");
    }
    for (const [k, vals] of Object.entries(d.headers)) {
      if (!Array.isArray(vals) || !vals.every((x) => typeof x === "string")) {
        throw new Error("invalid response header values");
      }
      headers[k] = [...vals];
    }
  }
  const body = decodeStrictBase64(d.body);
  return { status, headers, body };
}

export function parseStatus(obj: unknown): Status {
  const d = rejectUnknown(
    obj,
    new Set([
      "active_stream",
      "generation",
      "last_update_unix",
      "cert_not_after_unix",
      "relay_connected",
      "grant_expires_unix",
      "stale",
    ]),
  );
  const active_stream = d.active_stream ?? "";
  const generation = d.generation ?? 0;
  const last_update_unix = d.last_update_unix ?? 0;
  const cert_not_after_unix = d.cert_not_after_unix ?? 0;
  const relay_connected = d.relay_connected ?? false;
  const grant_expires_unix = d.grant_expires_unix ?? 0;
  const stale = d.stale ?? false;
  if (
    typeof active_stream !== "string" ||
    !isUint(generation, Number.MAX_SAFE_INTEGER) ||
    typeof last_update_unix !== "number" ||
    !Number.isInteger(last_update_unix) ||
    typeof cert_not_after_unix !== "number" ||
    !Number.isInteger(cert_not_after_unix) ||
    typeof relay_connected !== "boolean" ||
    !isUint(grant_expires_unix, Number.MAX_SAFE_INTEGER) ||
    typeof stale !== "boolean"
  ) {
    throw new Error("invalid diagnostics status");
  }
  return {
    active_stream,
    generation,
    last_update_unix,
    cert_not_after_unix,
    relay_connected,
    grant_expires_unix,
    stale,
  };
}

export class BrokerClient {
  readonly socketPath: string;
  readonly timeoutMs: number;

  constructor(socketPath: string, timeoutMs = 35_000) {
    if (!socketPath) {
      throw new Error("socketPath is required");
    }
    this.socketPath = socketPath;
    this.timeoutMs = timeoutMs;
  }

  rawRequest(
    method: string,
    path: string,
    body?: Buffer,
    headers?: Record<string, string>,
  ): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: Buffer }> {
    return new Promise((resolve, reject) => {
      const reqHeaders: Record<string, string | number> = {
        "Accept-Encoding": "identity",
        ...(headers ?? {}),
      };
      if (body !== undefined) {
        reqHeaders["Content-Length"] = body.length;
      }
      const req = http.request(
        {
          socketPath: this.socketPath,
          path: PREFIX + path,
          method,
          headers: reqHeaders,
          timeout: this.timeoutMs,
        },
        (res) => {
          const chunks: Buffer[] = [];
          let total = 0;
          res.on("data", (chunk: Buffer) => {
            total += chunk.length;
            if (total > MAX_RESPONSE_BYTES) {
              req.destroy();
              reject(new BrokerError("LIMIT", 413, "broker response exceeded 2 MiB limit"));
              return;
            }
            chunks.push(chunk);
          });
          res.on("end", () => {
            resolve({
              status: res.statusCode ?? 0,
              headers: res.headers,
              body: Buffer.concat(chunks),
            });
          });
          res.on("error", reject);
        },
      );
      req.on("timeout", () => {
        req.destroy(new Error("broker request timed out"));
      });
      req.on("error", reject);
      if (body !== undefined) {
        req.write(body);
      }
      req.end();
    });
  }

  private decodeOrThrow(status: number, body: Buffer): unknown {
    if (status !== 200) {
      const text = body.subarray(0, 64).toString("utf8").trim();
      const known = (BROKER_ERROR_CODES as readonly string[]).includes(text);
      throw new BrokerError(known ? text : "DENIED", status, text || "broker rejected request");
    }
    try {
      return JSON.parse(body.toString("utf8"));
    } catch {
      throw new BrokerError("ENCODING", status, "invalid broker JSON response");
    }
  }

  async identityWithNonce(): Promise<{ summary: Summary; nonce: string }> {
    const res = await this.rawRequest("GET", "identity");
    const data = this.decodeOrThrow(res.status, res.body);
    const rawNonce = res.headers[NONCE_HEADER.toLowerCase()];
    const nonce = Array.isArray(rawNonce) ? rawNonce[0] : rawNonce ?? "";
    if (!nonce) {
      throw new BrokerError("DENIED", res.status, "missing Ndx-Request-Id nonce header");
    }
    return { summary: parseSummary(data), nonce };
  }

  async identity(): Promise<Summary> {
    const { summary } = await this.identityWithNonce();
    return summary;
  }

  async resolve(name: string): Promise<Discovery> {
    const res = await this.rawRequest("GET", `resolve?name=${encodeURIComponent(name)}`);
    return parseDiscovery(this.decodeOrThrow(res.status, res.body));
  }

  async verify(ref: ServiceRef, evidence?: Uint8Array): Promise<VerifiedService> {
    const payload: Record<string, unknown> = { ...ref };
    if (evidence !== undefined) {
      if (evidence.length === 0 || evidence.length > MAX_WIRE) {
        throw new Error("evidence length out of bounds");
      }
      payload.evidence = Buffer.from(evidence).toString("base64");
    }
    validateVerifyPayload(payload);
    const { nonce } = await this.identityWithNonce();
    const res = await this.rawRequest("POST", "verify", Buffer.from(JSON.stringify(payload), "utf8"), {
      [NONCE_HEADER]: nonce,
      "Content-Type": "application/json",
    });
    return parseVerifiedService(this.decodeOrThrow(res.status, res.body));
  }

  async call(op: CallRequest): Promise<ResponsePayload> {
    const wire = validateCall(op);
    const { nonce } = await this.identityWithNonce();
    const res = await this.rawRequest("POST", "call", Buffer.from(JSON.stringify(wire), "utf8"), {
      [NONCE_HEADER]: nonce,
      "Content-Type": "application/json",
    });
    return parseResponse(this.decodeOrThrow(res.status, res.body));
  }

  async diagnostics(): Promise<Status> {
    const res = await this.rawRequest("GET", "diagnostics");
    return parseStatus(this.decodeOrThrow(res.status, res.body));
  }
}
