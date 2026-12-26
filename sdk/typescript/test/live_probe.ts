// SPDX-License-Identifier: Apache-2.0
// Live ndx-netd Unix-socket integration probe for @ndx-au/ndx-broker.

import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { BrokerClient, BrokerError, decodeDeviceID } from "../src/index.ts";

async function main(): Promise<void> {
  const sock = process.env.NDX_BROKER_SOCKET;
  const providerName = process.env.NDX_PROVIDER_NAME;
  const providerId = process.env.NDX_PROVIDER_DEVICE_ID;
  const jobsId = process.env.NDX_JOBS_DEVICE_ID ?? providerId;
  assert.ok(sock && providerName && providerId && jobsId, "missing required NDX_* env vars");

  const client = new BrokerClient(sock);

  // 1. identity()
  const me = await client.identity();
  assert.ok(me.device_id.startsWith("ndi:"), `bad device_id: ${me.device_id}`);
  assert.ok(me.generation >= 1);
  assert.ok(me.peers >= 1);

  // 2. resolve()
  const disc = await client.resolve(providerName);
  assert.equal(disc.device_id, providerId);
  assert.equal(disc.stale, false);
  const inv = disc.services.find((s) => s.Name === "inventory");
  assert.ok(inv, "missing inventory service");

  // 3. verify()
  const verified = await client.verify({
    Provider: decodeDeviceID(disc.device_id),
    Name: inv.Name,
    Action: "read",
    Port: inv.Port,
    Protocol: inv.Protocol,
    Class: 1,
  });
  assert.ok(verified.Generation >= 1);
  assert.equal(verified.Ref.Name, "inventory");

  // 4. C1 call()
  const c1 = await client.call({
    name: providerName,
    service_name: "inventory",
    action: "read",
    consequence: 1,
    method: "GET",
    path: "/inventory",
  });
  assert.equal(c1.status, 200);
  assert.deepEqual(JSON.parse(c1.body.toString("utf8")), { ok: "c1" });

  // 5. C2 call()
  const c2 = await client.call({
    target_device_id: jobsId,
    service_name: "jobs",
    action: "invoke",
    consequence: 2,
    method: "POST",
    path: "/jobs/1",
    operation_id: "ts-op-1",
    content_type: "application/json",
    body: Buffer.from('{"item":2}', "utf8"),
  });
  assert.equal(c2.status, 200);
  assert.deepEqual(JSON.parse(c2.body.toString("utf8")), { op: "ts-op-1", item: 2 });

  // 6. diagnostics()
  const diag = await client.diagnostics();
  assert.ok(diag.generation >= 1);
  assert.equal(diag.stale, false);

  // --- Mandatory known-bad controls against live Unix socket ---

  // Control A: Reusing an Ndx-Request-Id nonce fails closed with HTTP 403 / REPLAY.
  const { nonce } = await client.identityWithNonce();
  const c1Body = Buffer.from(
    JSON.stringify({
      name: providerName,
      service_name: "inventory",
      action: "read",
      consequence: 1,
      method: "GET",
      path: "/inventory",
    }),
    "utf8",
  );
  const first = await client.rawRequest("POST", "call", c1Body, {
    "Ndx-Request-Id": nonce,
    "Content-Type": "application/json",
  });
  assert.equal(first.status, 200);
  const replay = await client.rawRequest("POST", "call", c1Body, {
    "Ndx-Request-Id": nonce,
    "Content-Type": "application/json",
  });
  assert.equal(replay.status, 403);
  assert.equal(replay.body.toString("utf8").trim(), "REPLAY");

  // Control B: C2 write without operation_id fails client-side AND raw server-side (403 DENIED).
  await assert.rejects(
    () =>
      client.call({
        target_device_id: jobsId,
        service_name: "jobs",
        action: "invoke",
        consequence: 2,
        method: "POST",
        path: "/jobs/1",
        body: Buffer.from("{}", "utf8"),
      }),
    /invalid C2 call/,
  );
  const { nonce: nonceC2 } = await client.identityWithNonce();
  const rawBadC2 = await client.rawRequest(
    "POST",
    "call",
    Buffer.from(
      JSON.stringify({
        target_device_id: jobsId,
        service_name: "jobs",
        action: "invoke",
        consequence: 2,
        method: "POST",
        path: "/jobs/1",
        content_type: "application/json",
        body: "e30=",
      }),
      "utf8",
    ),
    { "Ndx-Request-Id": nonceC2, "Content-Type": "application/json" },
  );
  assert.equal(rawBadC2.status, 403);
  assert.equal(rawBadC2.body.toString("utf8").trim(), "DENIED");

  // Control C: Unauthorized service or unauthorized action fails closed with HTTP 403 / DENIED.
  for (const bad of [
    {
      name: providerName,
      service_name: "forbidden",
      action: "read",
      consequence: 1,
      method: "GET",
      path: "/forbidden",
    },
    {
      target_device_id: jobsId,
      service_name: "jobs",
      action: "delete",
      consequence: 2,
      method: "POST",
      path: "/jobs/1",
      operation_id: "ts-bad-1",
      body: Buffer.from("{}", "utf8"),
    },
  ]) {
    await assert.rejects(
      () => client.call(bad),
      (err: unknown) => err instanceof BrokerError && err.status === 403 && err.code === "DENIED",
    );
  }

  // Control D: C1 with operation_id or non-empty body fails closed client-side AND server-side.
  await assert.rejects(() =>
    client.call({
      name: providerName,
      service_name: "inventory",
      action: "read",
      consequence: 1,
      method: "GET",
      operation_id: "unexpected",
    }),
  );
  await assert.rejects(() =>
    client.call({
      name: providerName,
      service_name: "inventory",
      action: "read",
      consequence: 1,
      method: "GET",
      body: Buffer.from("abc", "utf8"),
    }),
  );
  const { nonce: nonceC1 } = await client.identityWithNonce();
  const rawBadC1 = await client.rawRequest(
    "POST",
    "call",
    Buffer.from(
      JSON.stringify({
        name: providerName,
        service_name: "inventory",
        action: "read",
        consequence: 1,
        operation_id: "unexpected",
      }),
      "utf8",
    ),
    { "Ndx-Request-Id": nonceC1, "Content-Type": "application/json" },
  );
  assert.equal(rawBadC1.status, 403);
  assert.equal(rawBadC1.body.toString("utf8").trim(), "DENIED");

  console.log("TYPESCRIPT_LIVE_BROKER_OK");
}

await main();
