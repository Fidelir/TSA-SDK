# SDK Contract (v1.0.0)

This document is normative for every SDK in this repository (Python, Node.js, Go, Rust, C#, Java, PHP, PowerShell). The Bash implementation is a standalone CLI tool (`tools/cli-bash/`) that follows the same verification rules and JSON output, but is not an embeddable SDK. The cross-language test suite (`tests/run_suite.py`) enforces this contract by comparing the JSON produced by every language for the same inputs.

## 1. Stateless, in-memory operation

SDKs perform no filesystem access. They do not open, read, write, create, or stat files or directories, and they do not use temporary files, the current working directory, or environment variables. All inputs and outputs are byte arrays, caller-managed streams, or precomputed digests held in memory.

| Concern | Who does it |
|---|---|
| Hashing the document | SDK, from `data` bytes, a caller-owned `stream`, or a caller-computed `digest` |
| Reading token / CA / CRL files | Caller (pass bytes) |
| Writing the token | Caller (`StampResult.tokenDer`) |
| HTTP | SDK default transport, or a caller-supplied `transport` |

SDKs hold no global mutable state. They do not register crypto providers, install error handlers, change warning filters, or mutate result objects during serialization. Concurrent calls are independent.

## 2. `stamp(options) -> StampResult`

| Option | Type | Default | Notes |
|---|---|---|---|
| `data` | bytes | – | Exactly one of `data`, `stream`, `digest` is required. |
| `stream` | readable stream | – | Read to EOF in chunks; never closed by the SDK. |
| `digest` | bytes | – | Precomputed hash; its length must match `hashAlg` (32/48/64). |
| `hashAlg` | `sha256` \| `sha384` \| `sha512` | `sha256` | |
| `tsaUrl` | string | `https://trust.fidelir.com/tsa` | Must be an absolute `http`/`https` URL. |
| `policyOid` | string | `0.4.0.2023.1.1` | |
| `timeout` | seconds | `15` | Per HTTP request. Must be positive and at most `600`. |
| `transport` | callable | built-in | See §5. |

Before returning `ok`, `stamp` verifies the response: PKIStatus `granted`/`grantedWithMods`, strict DER (§6), exactly one SignerInfo, CMS signature + ESSCertIDv2 against the embedded TSU certificate, nonce, policy, and messageImprint. Any failure yields `exitCode 2`, `verification/response`, and no token bytes.

TSA rejection message format:

```
TSA rejected request: status=<status>, failInfo=<name[,name]|none>, statusString=<text|none>
```

`failInfo` names are RFC 3161 identifiers (`badAlg`, `badRequest`, `badDataFormat`, `timeNotAvailable`, `unacceptedPolicy`, `unacceptedExtension`, `addInfoNotAvailable`, `systemFailure`) in bit order. Multiple `statusString` entries are joined with `; `.

## 3. `verify(options) -> VerifyResult`

| Option | Type | Default | Notes |
|---|---|---|---|
| `token` | bytes | required | DER `TimeStampToken` or `TimeStampResp`. |
| `data` / `stream` / `digest` | | – | Exactly one. A `digest` must use the token's messageImprint algorithm. |
| `nonce` | hex string | – | `^(0x)?[0-9a-fA-F]{1,256}$`. An empty string is a usage error, not "unset". |
| `policyOid` | string | `0.4.0.2023.1.1` | |
| `ca` | bytes (DER/PEM) | – | When absent, the Fidelir Root CA is fetched and SPKI-pinned. |
| `ocspUrl` / `crlUrl` | string | – | Caller overrides (absolute `http`/`https`). |
| `offlineCrl` | bytes (DER/PEM) | – | Revocation from this CRL; AIA fetching disabled. |
| `offline` | bool | `false` | No network at all. Requires `ca` and `offlineCrl`. |
| `allowHttp` | bool | `false` | Network policy, §4. |
| `allowPrivateNetwork` | bool | `false` | Network policy, §4. |
| `timeout` | seconds | `15` | Per HTTP request. Must be positive and at most `600`. |
| `transport` | callable | built-in | See §5. |

`verify` never throws for usage, transport, or verification failures; it returns a `VerifyResult`.

## 4. Network policy for certificate-embedded URLs

URLs taken from certificates (AIA caIssuers, AIA OCSP, CRL Distribution Points) are attacker-influenced. Before any request, the SDK evaluates them in this order:

1. Scheme must be `http` or `https`, otherwise **blocked**: `unsupported URL scheme`.
2. `http` is **blocked** unless `allowHttp`: `plain HTTP not allowed`.
3. Unless `allowPrivateNetwork`, the host (an IP literal, or every address it resolves to) must be public. Loopback, private (RFC 1918), CGNAT (100.64/10), link-local, unspecified, multicast, reserved (240/4, broadcast), benchmarking (198.18/15), IETF (192.0.0/24), IPv6 ULA (fc00::/7), link-local (fe80::/10), site-local (fec0::/10), and IPv4-mapped forms of these are **blocked**: `non-public address <ip>`. A DNS failure is a transport failure of that URL.
4. **Address pinning (DNS rebinding defence).** The addresses validated in step 3 are pinned: the built-in transport dials them directly, keeping the URL host in the TLS server name and the `Host` header, so a second resolution cannot substitute a different address between the policy check and the connection. `allowPrivateNetwork` waives the policy, so no addresses are pinned in that mode.

A blocked URL is skipped and recorded in `warnings`:

```
Skipped <kind> URL <url>: <reason>
```

`<kind>` is `AIA caIssuers`, `AIA OCSP`, or `CRL distribution point`. After a skip, OCSP falls back to the default Fidelir OCSP URL, CDP falls back to the default Fidelir CRL URL, and chain building continues with the other candidates. Caller-configured URLs (`tsaUrl`, `ocspUrl`, `crlUrl`) are trusted configuration: only the scheme check applies to them.

## 5. Transport

All HTTP goes through one function with this shape:

```
transport(request) -> bytes
request = { method: "GET"|"POST", url, body?, contentType?, maxBytes, timeout, pinnedAddresses? }
```

It must return the body of a `200` response and fail (exception/error) on any other status, redirect, timeout, or a body longer than `maxBytes`. The SDK re-checks `maxBytes`. The built-in transport refuses redirects. When `pinnedAddresses` is present in the request, the built-in transport dials those addresses (§4 step 4); a **custom transport receives the pinned addresses in the request object but is responsible for honouring them itself** — resolving the host again inside a custom transport reintroduces the rebinding window. A caller transport is how proxies, mTLS, connection pools, or test doubles are plugged in. Limits: TSA response and AIA/OCSP 2 MiB, CRL 10 MiB, at most 4 AIA fetches per verification.

## 6. Strict DER

The whole token (or `TimeStampResp`) and the encapsulated `TSTInfo` must be strict DER:

- definite, minimal lengths (at most 4 length octets); no indefinite length; no trailing bytes;
- nesting depth at most 32;
- no constructed encoding of primitive universal types;
- `BOOLEAN` is `0x00` or `0xFF`; `INTEGER`/`ENUMERATED` minimally encoded;
- elements of every universal `SET` (`0x31`) sorted by their encodings.

`signedAttrs` (re-tagged as `SET`) must also be sorted. Explicitly encoded DEFAULT values (e.g. `ordering FALSE`, ESSCertIDv2 `hashAlgorithm sha256`) are tolerated for interoperability with third-party TSAs. Violation: `verification/structure`, message `Non-DER encoding: <reason> at offset <n>`.

`genTime` must match `YYYYMMDDHHMMSS[.f+]Z` with no trailing zero in the fraction.

## 7. CMS signature rules

- Exactly one SignerInfo; the signer certificate is found by `issuerAndSerialNumber` (byte-exact issuer) or `subjectKeyIdentifier`.
- `digestAlgorithm` ∈ {SHA-256, SHA-384, SHA-512}.
- `signatureAlgorithm` must match the key type: `rsaEncryption`, `sha{256,384,512}WithRSAEncryption` require an RSA key; `ecdsa-with-SHA{256,384,512}` require an EC key (P-256, P-384, P-521). A hash-bound OID must match `digestAlgorithm`. RSA keys 2048–8192 bits.
- `signedAttrs` present and sorted; exactly one `contentType` (= id-ct-TSTInfo), one `messageDigest`, one `signingCertificateV2`, each with exactly one value.
- ESSCertIDv2: every entry uses a hash ∈ {SHA-256, SHA-384, SHA-512} whose length matches the algorithm. The first entry must match the signer certificate (the one selected by `sid`); if its `issuerSerial` is present, the directoryName and serial must equal the signer certificate's issuer and serial. Every further entry must match a certificate embedded in the token.

## 8. Chain building

Depth-first path building from the TSU certificate to the trust anchor (max 8 intermediates). Names are compared byte-exact (DER). An intermediate candidate must have a valid signature over the child (SHA-256/384/512), `BasicConstraints CA=TRUE`, `keyCertSign` if KeyUsage is present, validity covering `genTime`, and a satisfied `pathLenConstraint`. A candidate that fails is skipped and the search continues (decoy/expired/cross-certificates do not abort the search). Missing intermediates may be fetched via AIA caIssuers (DER certificate, PEM bundle, or PKCS#7 `.p7c`), subject to §4. If no path exists and an AIA fetch failed in transport, the result is `transport/certChain` (exit 1), otherwise `verification/certChain` (exit 2).

## 9. Revocation

TSU certificate only. OCSP first (override → AIA → default), CRL fallback only when OCSP fails in transport (override → CDP → default). OCSP: SHA-1 CertID with all four fields matched, ResponderID byName/byKey, delegated responder requires `id-kp-OCSPSigning` and `id-pkix-ocsp-nocheck`, mandatory `nextUpdate`, signatures SHA-256/384/512 only. CRL: issued by the TSU issuer, `cRLSign`, SHA-256/384/512 signature, mandatory `nextUpdate`, delta CRLs rejected, IDP scope restrictions rejected except `onlyContainsUserCerts`.

## 10. Output formatting

| Field | Format |
|---|---|
| `serial`, `nonce` | lowercase hex, no leading zeros, `-` prefix if negative |
| `genTime` | `YYYY-MM-DDTHH:MM:SS.mmmZ` (truncated to milliseconds) |
| `rootSubject` | RFC 4514: RDNs in reverse order joined by `,`, multi-valued RDNs joined by `+`; short names `CN L ST O OU C STREET DC UID`, other types as dotted OID; values escaped per RFC 4514 (`\` `"` `+` `,` `;` `<` `>`, leading `#`/space, trailing space, NUL as `\00`); non-ASCII kept as UTF-8 |
| `thisUpdate` / `nextUpdate` | `YYYY-MM-DDTHH:MM:SSZ` |
| `checks` | insertion order: structure, cmsSignature, messageImprint, policyAndNonce, tsuProfile, certChain, revocation |

Fields are populated at a fixed step and remain populated on later failures:

| Step | Fields set (before the step's own checks can fail) |
|---|---|
| structure | `serial`, `genTime` (after the token parsed and `genTime` is canonical) |
| messageImprint | `hashAlgorithm`, `imprint` (only if the imprint algorithm is allowed) |
| policyAndNonce | `policy`, `nonce` (token values) |
| certChain | `chainLength`, `rootSubject` (only on success) |
| revocation | `revocation` (only on success) |

Fixed check details:

| Check | Detail on success |
|---|---|
| structure | `valid CMS SignedData / TSTInfo` |
| cmsSignature | `CMS signature & ESSCertIDv2 valid` |
| messageImprint | `<SHA-n> matches (<first 16 hex>...)` |
| policyAndNonce | `policy=<oid>, nonce=<16+ hex>` or `nonce=present (unchecked)` / `nonce=none (unchecked)` |
| tsuProfile | `CA:FALSE, critical-only timeStamping EKU, KeyUsage & validity at <genTime>` |
| certChain | `<n>-cert chain verified against <rootSubject>` |
| revocation | `OCSP good (thisUpdate=<t>, nextUpdate=<t>)` or `CRL good (<source>, nextUpdate=<t>)` |

Fixed warnings:

- `Fetched missing intermediate CA via AIA caIssuers (<url>)`
- `Ignored unusable AIA caIssuers response (<url>): <reason>`
- `Skipped <kind> URL <url>: <reason>`
- `OCSP transport unavailable (<reason>); fell back to CRL <url>`

Revocation `source` for an in-memory offline CRL is `offline-memory`.
