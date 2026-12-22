# v3.0-draft interoperability fixtures

Run from the repository root with Python 3.11 or newer, uv and OpenSSL 3.5+ with Ed25519 and ML-DSA-87.

```sh
uv run conformance/generate_v3.py --write
uv run conformance/generate_v3.py --verify
```

The [generator](../generate_v3.py) rebuilds all three files, checks signatures with OpenSSL, checks the registry and exercises the [CDDL subset used by these fixtures](../fixture_schema.py). Verification compares exact bytes without writing the expected files. The [Python ML-DSA-87 signer](../mldsa87_fixture.py) uses public test inputs and variable-time arithmetic. Never use it with operational secrets.

## Reading the files

* Each named signed case gives lowercase hex for the envelope (`wire`), exact message (`signing_input`), ordered raw public keys, signatures and 32-byte record ID. See the [registry](../../core/registry.md). Decode into fixed-position arrays and unsigned 64-bit integers. Genesis end times intentionally exceed signed int64. Reject noncanonical bytes before trusting decoded values.
* Verify at Unix second 1800000000 unless a case overrides it. Treat cases as individual tests. Genesis establishes the client, KeyRotation moves it to the client signer and ServerGenesis establishes the provider. IPParent delegates IPCapability to the client. DirectIPCapability is a separate grant path. Delegated precedes the withdrawal in RevocationTombstone. Test the revoked case after installing AuthorityCheckpoint.
* Mode 0 records beginning with Static form an independent scenario. Never install both manifest alternatives at the same position. ReplacementBinding supplies context for the clone case. RecoveryRecord tests signing and hashing only. TLS fingerprints, exporter, receipt and successor references are synthetic inputs. The frames object uses decimal type keys and includes the forwarded DATA result. Its opaque DATA tests framing only.
* Each negative case names the expected registry reason. Use positive evidence by referenced name. Test IPDelegated against DirectIPCapability and ServiceGrant. For rollback use the supplied generation floor. For clone retain the prior incarnation and require quarantine. For oversize parse a relay frame. Isolate each rejection from all other cases.

## Independent signature comparison

With Go 1.27 or newer (using standard-library `crypto/ed25519` and `crypto/mldsa` with zero external dependencies), run from the repository root:

```sh
go run conformance/check_v3.go conformance/v3/*.json
```

The [Go checker](../check_v3.go) regenerates each named signer's public keys and deterministic signatures, including valid signatures on semantically rejected cases. Seeds are SHA-256 of ASCII `fixture/` followed by the signer name, with `/87` appended only for ML-DSA-87. Use `mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)` and `SignDeterministic` with nil options (`Context == ""`). Compare every byte. The check consumes the supplied signing inputs. The implementation conformance suite must independently reconstruct those inputs, validate encoding, authorization and state transitions, and exercise rejection cases.
