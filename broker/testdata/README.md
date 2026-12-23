# Broker v1 fixtures

Each entry in `protocol.json` contains a message kind, expected validity and a JSON payload.
Use HTTP/1.1 over an authenticated Unix stream with the prefix `/broker/v1/`.

* GET `identity` returns `identity` and a fresh `Ndx-Request-Id` response header.
* GET `resolve?name=provider.default.ndx.internal` returns `resolve`.
* POST `verify` takes `verify` and returns `verified`.
* POST `call` takes `call_c1` or `call_c2` and returns `response`.

Each POST consumes one fresh ID in the same header and sends application/json.
IDs in wire records are arrays of 32 octets. Byte strings use standard padded base64.
The `error` fixture wraps an HTTP status and its literal **plain text** body,
including the newline. Unknown error codes must fail closed.
