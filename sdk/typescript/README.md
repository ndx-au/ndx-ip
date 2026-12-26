# @ndx-au/ndx-broker (TypeScript SDK)

Thin, zero-dependency TypeScript client for the `ndx-netd` `/broker/v1/` Unix domain
socket IPC protocol and `PNX1` ingress frame validation, runnable directly on Node.js 22+.

## Features

- Zero third-party npm dependencies (uses `node:http`, `node:net`, `node:buffer`).
- Erasable TypeScript syntax runnable directly with Node.js 22+ built-in type stripping.
- Automatic single-use `Ndx-Request-Id` nonce acquisition via `GET /broker/v1/identity` before every `POST /broker/v1/verify` and `POST /broker/v1/call`.
- Client-side C1/C2 contract validation, `2 MiB` response cap, typed `BrokerError(code, status, message)`, and `PNX1` frame codec/validation.

## Usage

```ts
import { BrokerClient } from "./src/index.ts";

const client = new BrokerClient("/run/ndx-netd/broker.sock");
const me = await client.identity();
const disc = await client.resolve("provider.default.ndx.internal");
const resp = await client.call({
  name: "provider.default.ndx.internal",
  service_name: "inventory",
  action: "read",
  consequence: 1,
  method: "GET",
  path: "/inventory",
});
```

## Running Tests

```sh
node --test sdk/typescript/test/*.test.ts
```
