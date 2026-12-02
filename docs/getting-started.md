# Getting Started

This guide shows how to obtain a time-stamp token from the Fidelir public RFC 3161 TSA and verify the resulting DER-encoded `TimeStampToken` locally: first from the command line (the Bash CLI or a command-line test driver), then from an SDK.

## 1. Download and Pin the Trust Anchor

Although every verifier can fetch `https://trust.fidelir.com/cer/root.cer` automatically if `--ca` is omitted — and verifies its SubjectPublicKeyInfo (SPKI) SHA-256 pin (`5ca9772d54a693cb7cbe9f44339b9d133b38cb3897c3ba1217f4438460f10dfd`) before trusting it — production systems should still pin a locally verified copy of the Root CA certificate (`--ca root.cer`):

```bash
curl -fsSL https://trust.fidelir.com/cer/root.cer -o root.cer
openssl x509 -inform DER -in root.cer -noout -subject -fingerprint -sha256
```

Optional CRL snapshot for verification in environments without network access:

```bash
curl -fsSL https://trust.fidelir.com/crl/root.crl -o root.crl
```

## 2. Verify the Included Test Vector

```bash
sha256sum test-vectors/sample.bin
cat test-vectors/expected-hash.txt
```

The computed SHA-256 digest matches `test-vectors/expected-hash.txt`:

```text
9d390449ee35c056b04a8e49e9f34cc31a478409393f4ba246524e3fd2e14b34
```

## 3. Stamp a File or String

The Bash CLI and every test driver accept `--file <path>` (stream-hashed, suitable for large files; drivers cap files at 16 MiB), `--text <string>`, or `--digest <hex>` (a precomputed hash whose length matches `--hash`), plus optional `--hash sha256|sha384|sha512` (default `sha256`). Only the digest is sent over HTTPS; the original bytes never leave your host.

Example (Bash CLI):

```bash
tools/cli-bash/fidelir-tsa stamp --file test-vectors/sample.bin --out /tmp/sample.tst
```

Example stamping a UTF-8 string (Go test driver):

```bash
(cd tests/harness/go && go run . stamp --text "Contract revision 42" --out /tmp/string.tst)
```

Output format (the same JSON from every SDK, driver and the CLI; see [json-schema.md](json-schema.md)):

```json
{
  "ok": true,
  "exitCode": 0,
  "status": "granted",
  "policy": "0.4.0.2023.1.1",
  "hashAlgorithm": "SHA-256",
  "imprint": "9d390449ee35c056b04a8e49e9f34cc31a478409393f4ba246524e3fd2e14b34",
  "nonce": "7a9f21c840b1d305",
  "serial": "4100fce3611ee308a94224390cea20680322637e",
  "genTime": "2026-11-28T12:56:48.200Z",
  "accuracy": "10ms",
  "tokenSize": 5285,
  "error": null
}
```

The token is written atomically to `--out` (default `token.tst`). Pass `--include-token-base64` if you also want the raw DER token embedded as `"tokenBase64"` in the JSON output. Save `"nonce"` if you want to enforce anti-replay nonce verification immediately after issuance.

## 4. Verify Locally

```bash
tools/cli-bash/fidelir-tsa verify \
  --token /tmp/sample.tst \
  --file test-vectors/sample.bin \
  --nonce 7a9f21c840b1d305 \
  --ca root.cer
```

Offline verification with a pre-fetched Root CRL. `--offline` guarantees zero outbound network requests and requires both `--ca` and `--offline-crl`:

```bash
python3 tests/harness/python/cli.py verify \
  --token /tmp/sample.tst \
  --file test-vectors/sample.bin \
  --ca root.cer \
  --offline-crl root.crl \
  --offline
```

All verifiers print a single `VerifyResult` JSON document to stdout with `valid`, `exitCode`, `checks`, `revocation`, `warnings`, and `error`.

## 5. From an SDK

The SDKs take bytes instead of paths and perform no filesystem access, so the application reads the token, Root CA and CRL itself. The offline verification from step 4 in Python:

```python
from pathlib import Path
from fidelir_tsa import verify

vr = verify(
    token=Path("/tmp/sample.tst").read_bytes(),
    data=Path("test-vectors/sample.bin").read_bytes(),
    ca=Path("root.cer").read_bytes(),
    offline_crl=Path("root.crl").read_bytes(),
    offline=True,
)
print(vr.valid, vr.revocation.source if vr.revocation else None)   # True offline-memory
```

Examples for all eight SDKs are in the [README](../README.md#embedding-sdk-usage); the full option list is in [sdk-contract.md](sdk-contract.md).

## 6. Cross-Language & OpenSSL Interoperability

Every client produces a standard DER-encoded RFC 3161 `TimeStampToken` (CMS `ContentInfo` / `SignedData`). A token produced by any language can be verified by any other language in this repository and by OpenSSL:

```bash
openssl x509 -inform DER -in root.cer -out root.pem
openssl ts -verify \
  -in /tmp/sample.tst \
  -token_in \
  -data test-vectors/sample.bin \
  -CAfile root.pem
```

Expected output:

```text
Verification: OK
```

## Common CLI Flags

Shared by the Bash CLI and all test drivers (`tests/harness/<lang>/`). Valued flags accept both `--flag value` and `--flag=value`.

| Flag | Applies to | Default | Description |
|---|---|---|---|
| `--file <path>` | stamp, verify | — | Input file (exactly one of `--file`, `--text`, `--digest`) |
| `--text <string>` | stamp, verify | — | UTF-8 string input |
| `--digest <hex>` | stamp, verify | — | Precomputed digest; for verify it must use the token's hash algorithm |
| `--out <path>` | stamp | `token.tst` | Output file for the DER `TimeStampToken` (written atomically) |
| `--hash <alg>` | stamp | `sha256` | Hash algorithm for `messageImprint` (`sha256`, `sha384`, or `sha512`) |
| `--include-token-base64` | stamp | off | Include `"tokenBase64"` in the JSON output |
| `--tsa-url <url>` | stamp | `https://trust.fidelir.com/tsa` | Public RFC 3161 TSA endpoint |
| `--policy <oid>` | stamp, verify | `0.4.0.2023.1.1` | Expected / requested TSA Policy OID |
| `--token <path>` | verify | — | Path to DER `TimeStampToken` (also unwraps `TimeStampResp`) |
| `--nonce <hex>` | verify | *(optional)* | Expected nonce in hex (with or without `0x`, up to 256 digits) |
| `--ca <path>` | verify | *(auto-fetch + SPKI pin)* | Local DER or PEM Root CA certificate |
| `--ocsp-url <url>` | verify | *(TSU AIA, else Fidelir default)* | Override OCSP responder URL |
| `--crl-url <url>` | verify | *(TSU CDP, else Fidelir default)* | Override fallback CRL URL |
| `--offline-crl <path>` | verify | — | Use a local DER/PEM CRL for revocation (no OCSP, no AIA fetching) |
| `--offline` | verify | off | No network at all; requires `--ca` and `--offline-crl` |
| `--allow-http` | verify | off | Allow plain-HTTP URLs taken from certificates |
| `--allow-private-network` | verify | off | Allow certificate URLs that resolve to loopback/private/link-local addresses |

In the PowerShell SDK the same options are cmdlet parameters (`Invoke-FidelirStamp -Data/-Stream/-Digest -HashAlg -TsaUrl -PolicyOid`, `Test-FidelirTimestamp -Token -Data -Nonce -Ca -OfflineCrl -Offline -AllowHttp -AllowPrivateNetwork …`); the PowerShell test driver uses the `--flag` form above.
