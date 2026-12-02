# Unified JSON Result Schema

Every SDK (Python, Node.js, Go, Rust, C#, Java, PHP, PowerShell), every command-line test driver and the Bash CLI (`tools/cli-bash/fidelir-tsa`) produce the same camelCase JSON contract, so results can be parsed uniformly. The normative formatting rules are in [sdk-contract.md](sdk-contract.md) §10.

- **SDK libraries** return typed result objects; `StampResult` carries the raw DER token in `tokenDer` (`token_der` in Python and Rust, `TokenDER` in Go), which is never serialized. `stamp()` and `verify()` report usage, transport and verification failures in the result object rather than raising exceptions.
- **Command-line test drivers (`tests/harness/<lang>/`) and the Bash CLI** print **only** one JSON object to `stdout` (including usage, I/O, transport, and verification errors) and exit with `exitCode` (`0`, `1`, or `2`). Writing `--out` is performed by the driver; the path is not echoed in the JSON.

---

## `StampResult`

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
  "genTime": "2026-11-28T14:05:53.402Z",
  "accuracy": "10ms",
  "tokenSize": 5285,
  "error": null
}
```

| Field | Type | Description |
|---|---|---|
| `ok` | `boolean` | `true` when the TSA granted a token that passed response verification (and, for drivers, `--out` was written). |
| `exitCode` | `0 \| 1 \| 2` | `0` success, `1` usage/I/O/transport error, `2` TSA rejection or invalid response. |
| `status` | `string \| null` | RFC 3161 `PKIStatus` (`"granted"` or `"grantedWithMods"`). |
| `policy` | `string \| null` | Confirmed TSA Policy OID from `TSTInfo.policy`. |
| `hashAlgorithm` | `string \| null` | `"SHA-256"`, `"SHA-384"`, or `"SHA-512"`. |
| `imprint` | `string \| null` | Lowercase hex digest of the stamped input. |
| `nonce` | `string \| null` | Lowercase hex representation of the nonce echoed by the TSA. |
| `serial` | `string \| null` | Lowercase hex `TSTInfo.serialNumber` (leading zeros trimmed). |
| `genTime` | `string \| null` | Canonical UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SS.fffZ`). |
| `accuracy` | `string \| null` | Human-readable accuracy (e.g. `"10ms"`, `"1s"`, `"unspecified"`). |
| `tokenSize` | `integer` | Byte length of the raw DER `TimeStampToken`. |
| `error` | `ErrorInfo \| null` | Structured error object when `ok == false`, else `null`. |
| `tokenBase64` | `string` *(opt-in)* | Base64-encoded DER `TimeStampToken`. **Omitted by default**; included only when `--include-token-base64` (CLI) or `includeTokenBase64 = true` (SDK serializer) is explicitly passed. SDK callers read the raw bytes (`tokenDer`) directly. |

---

## `VerifyResult`

Illustrative example (values from a sample token against the Fidelir TSA):

```json
{
  "valid": true,
  "exitCode": 0,
  "serial": "4100fce3611ee308a94224390cea20680322637e",
  "genTime": "2026-11-28T14:05:53.402Z",
  "policy": "0.4.0.2023.1.1",
  "hashAlgorithm": "SHA-256",
  "imprint": "9d390449ee35c056b04a8e49e9f34cc31a478409393f4ba246524e3fd2e14b34",
  "nonce": "7a9f21c840b1d305",
  "chainLength": 2,
  "rootSubject": "CN=Fidelir Trust Services Root CA,2.5.4.97=NTRMD-1026023126883,O=Fidelir S.R.L.,L=Chișinău,C=MD",
  "revocation": {
    "method": "ocsp",
    "status": "good",
    "source": "https://trust.fidelir.com/ocsp/root",
    "thisUpdate": "2026-11-28T12:00:00Z",
    "nextUpdate": "2026-11-29T12:00:00Z",
    "fallbackUsed": false
  },
  "checks": {
    "structure":      { "passed": true, "detail": "valid CMS SignedData / TSTInfo" },
    "cmsSignature":   { "passed": true, "detail": "CMS signature & ESSCertIDv2 valid" },
    "messageImprint": { "passed": true, "detail": "SHA-256 matches (9d390449ee35c056...)" },
    "policyAndNonce": { "passed": true, "detail": "policy=0.4.0.2023.1.1, nonce=7a9f21c840b1d305" },
    "tsuProfile":     { "passed": true, "detail": "CA:FALSE, critical-only timeStamping EKU, KeyUsage & validity at 2026-11-28T14:05:53.402Z" },
    "certChain":      { "passed": true, "detail": "2-cert chain verified against CN=Fidelir Trust Services Root CA,2.5.4.97=NTRMD-1026023126883,O=Fidelir S.R.L.,L=Chișinău,C=MD" },
    "revocation":     { "passed": true, "detail": "OCSP good (thisUpdate=2026-11-28T12:00:00Z, nextUpdate=2026-11-29T12:00:00Z)" }
  },
  "warnings": [],
  "error": null
}
```

### `revocation` Object

| Field | Type | Description |
|---|---|---|
| `method` | `"ocsp" \| "crl"` | Revocation mechanism that produced the status. |
| `status` | `"good" \| "revoked" \| "unknown"` | Verified TSU certificate status. |
| `source` | `string` | OCSP URL, CRL URL, or `"offline-memory"` for a caller-supplied `offlineCrl`. |
| `thisUpdate` | `string \| null` | UTC ISO-8601 `thisUpdate` timestamp. |
| `nextUpdate` | `string \| null` | UTC ISO-8601 `nextUpdate` timestamp. |
| `fallbackUsed` | `boolean` | `true` only when OCSP failed due to a transport outage and CRL fallback succeeded (an explanatory entry is also appended to `warnings`). |

### `checks` Map

Keys correspond to the 7 mandatory local verification steps, in order:

1. `structure`
2. `cmsSignature`
3. `messageImprint`
4. `policyAndNonce`
5. `tsuProfile`
6. `certChain`
7. `revocation`

Each entry is `{ "passed": boolean, "detail": string }`. On failure, all completed checks up to and including the failing check (`passed: false`) are populated.

### `warnings` Array

Non-fatal events, in order of occurrence. The fixed formats are:

- `Fetched missing intermediate CA via AIA caIssuers (<url>)`
- `Ignored unusable AIA caIssuers response (<url>): <reason>`
- `Skipped <kind> URL <url>: <reason>` — a certificate URL blocked by the network policy (`unsupported URL scheme`, `plain HTTP not allowed`, `non-public address <ip>`)
- `OCSP transport unavailable (<reason>); fell back to CRL <url>`

### `error` Object (`ErrorInfo`)

```json
{
  "category": "verification",
  "step": "messageImprint",
  "message": "messageImprint mismatch: token=... input=..."
}
```

| Field | Values |
|---|---|
| `category` | `"usage"` \| `"io"` \| `"transport"` \| `"verification"` |
| `step` | `"cli"` \| `"input"` \| `"request"` \| `"http"` \| `"response"` \| `"output"` \| `"trustAnchor"` \| `"structure"` \| `"cmsSignature"` \| `"messageImprint"` \| `"policyAndNonce"` \| `"tsuProfile"` \| `"certChain"` \| `"revocation"` |
| `message` | Human-readable diagnostic message. |
