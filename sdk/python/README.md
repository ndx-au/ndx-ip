# ndx-broker (Python SDK)

Thin, zero-dependency Python 3.11+ client for the `ndx-netd` `/broker/v1/` Unix domain
socket IPC protocol and `PNX1` ingress frame validation.

## Features

- Pure Python standard library (`http.client`, `socket`, `json`, `base64`, `urllib.parse`, `ipaddress`).
- Automatic single-use `Ndx-Request-Id` nonce acquisition via `GET /broker/v1/identity` before every `POST /broker/v1/verify` and `POST /broker/v1/call`.
- Client-side C1/C2 request validation, strict `2 MiB` response cap, and typed `BrokerError(code, status, message)` mapping.
- Pure-stdlib `PNX1` request/response frame validator and encoder (`ndx_broker.pnx1`).

## Usage

```python
from ndx_broker import BrokerClient, Call

client = BrokerClient("/run/ndx-netd/broker.sock")
me = client.identity()
discovery = client.resolve("provider.default.ndx.internal")

resp = client.call(
    Call(
        name="provider.default.ndx.internal",
        service_name="inventory",
        action="read",
        consequence=1,
        method="GET",
        path="/inventory",
    )
)
```

## Running Tests

```sh
python3 -m unittest discover -s sdk/python -p 'test_*.py' -v
```
