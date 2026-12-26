// SPDX-License-Identifier: Apache-2.0
// Conformance and unit tests for @ndx-au/ndx-broker against pinned fixtures.

import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  BrokerClient,
  BrokerError,
  MAX_RESPONSE_BYTES,
  PNX1Error,
  decodeRequest,
  decodeResponse,
  encodeRequest,
  encodeResponse,
  parseDiscovery,
  parseResponse,
  parseSummary,
  parseVerifiedService,
  validErrorResponse,
  validateCallPayload,
  validateVerifyPayload,
} from "../src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const PROTOCOL_FIXTURES = path.join(REPO_ROOT, "broker", "testdata", "protocol.json");
const PNX1_FIXTURES = path.join(REPO_ROOT, "ingress", "phc", "testdata", "frames.json");

interface ProtocolVector {
  kind: string;
  valid: boolean;
  payload: Record<string, unknown>;
}

interface PNX1Vector {
  name: string;
  direction: "request" | "response";
  valid: boolean;
  frame_base64: string;
}

test("all 28 broker/testdata/protocol.json positive and negative vectors", () => {
  const cases = JSON.parse(readFileSync(PROTOCOL_FIXTURES, "utf8")) as ProtocolVector[];
  assert.equal(cases.length, 28, "expected all 28 broker protocol vectors");

  const expectedKinds = new Set([
    "identity",
    "resolve",
    "verify",
    "verified",
    "call_c1",
    "call_c2",
    "response",
    "error",
  ]);
  const seen = new Map<string, [boolean, boolean]>();

  cases.forEach((tc, idx) => {
    assert.ok(expectedKinds.has(tc.kind), `unknown fixture kind ${tc.kind}`);
    let gotValid = true;
    let roundTripped: unknown;
    try {
      switch (tc.kind) {
        case "identity":
          roundTripped = parseSummary(tc.payload);
          break;
        case "resolve":
          roundTripped = parseDiscovery(tc.payload);
          break;
        case "verify": {
          const { ref, evidence } = validateVerifyPayload(tc.payload);
          roundTripped = evidence ? { ...ref, evidence: evidence.toString("base64") } : ref;
          break;
        }
        case "verified":
          roundTripped = parseVerifiedService(tc.payload);
          break;
        case "call_c1":
          roundTripped = validateCallPayload(tc.payload, 1);
          break;
        case "call_c2":
          roundTripped = validateCallPayload(tc.payload, 2);
          break;
        case "response": {
          const parsed = parseResponse(tc.payload);
          roundTripped = {
            status: parsed.status,
            headers: parsed.headers,
            body: parsed.body.toString("base64"),
          };
          break;
        }
        case "error":
          gotValid = validErrorResponse(tc.payload.status, tc.payload.body);
          break;
        default:
          assert.fail(`unhandled kind ${tc.kind}`);
      }
    } catch {
      gotValid = false;
    }

    assert.equal(gotValid, tc.valid, `vector #${idx} (${tc.kind}) got valid=${gotValid}, want ${tc.valid}`);
    const flags = seen.get(tc.kind) ?? [false, false];
    if (tc.valid) {
      flags[0] = true;
      if (roundTripped !== undefined) {
        assert.deepEqual(roundTripped, tc.payload, `round-trip mismatch for ${tc.kind}`);
      }
    } else {
      flags[1] = true;
    }
    seen.set(tc.kind, flags);
  });

  assert.equal(seen.size, expectedKinds.size);
  for (const [kind, flags] of seen.entries()) {
    assert.deepEqual(flags, [true, true], `incomplete positive/negative vectors for ${kind}`);
  }
});

test("all 34 ingress/phc/testdata/frames.json positive and negative vectors", () => {
  const cases = JSON.parse(readFileSync(PNX1_FIXTURES, "utf8")) as PNX1Vector[];
  assert.equal(cases.length, 34, "expected all 34 PNX1 vectors");

  let validCount = 0;
  let invalidCount = 0;
  for (const tc of cases) {
    const raw = Buffer.from(tc.frame_base64, "base64");
    if (tc.direction === "request") {
      if (tc.valid) {
        const { meta, body } = decodeRequest(raw);
        const reencoded = encodeRequest(meta, body);
        const decodedAgain = decodeRequest(reencoded);
        assert.deepEqual(decodedAgain.meta, meta);
        assert.deepEqual(decodedAgain.body, body);
        validCount++;
      } else {
        assert.throws(() => decodeRequest(raw), PNX1Error, `expected failure for ${tc.name}`);
        invalidCount++;
      }
    } else if (tc.direction === "response") {
      if (tc.valid) {
        const { meta, body } = decodeResponse(raw);
        const reencoded = encodeResponse(meta, body);
        const decodedAgain = decodeResponse(reencoded);
        assert.deepEqual(decodedAgain.meta, meta);
        assert.deepEqual(decodedAgain.body, body);
        validCount++;
      } else {
        assert.throws(() => decodeResponse(raw), PNX1Error, `expected failure for ${tc.name}`);
        invalidCount++;
      }
    } else {
      assert.fail(`unknown direction ${tc.direction}`);
    }
  }
  assert.equal(validCount, 3);
  assert.equal(invalidCount, 31);
});

test("client-side C1/C2 contract checks and BrokerError mapping", () => {
  assert.throws(() =>
    validateCallPayload({
      name: "provider.default.ndx.internal",
      service_name: "jobs",
      action: "invoke",
      consequence: 2,
      method: "POST",
      path: "/jobs/1",
    }),
  );
  assert.throws(() =>
    validateCallPayload({
      name: "provider.default.ndx.internal",
      service_name: "inventory",
      action: "read",
      consequence: 1,
      method: "GET",
      path: "/inventory",
      body: Buffer.from("x").toString("base64"),
    }),
  );
  const err = new BrokerError("REPLAY", 403, "REPLAY");
  assert.equal(err.code, "REPLAY");
  assert.equal(err.status, 403);
  assert.match(err.message, /REPLAY/);
});

test("response size cap rejects payloads over 2 MiB with LIMIT 413", async () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "ndx-ts-sdk-"));
  const sockPath = path.join(tmpDir, "oversized.sock");
  const server = http.createServer((_req, res) => {
    const body = Buffer.alloc(MAX_RESPONSE_BYTES + 16, 0x41);
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": String(body.length) });
    res.end(body);
  });
  await new Promise<void>((resolve) => server.listen(sockPath, resolve));
  try {
    const client = new BrokerClient(sockPath, 5_000);
    await assert.rejects(
      () => client.identity(),
      (err: unknown) => err instanceof BrokerError && err.code === "LIMIT" && err.status === 413,
    );
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
