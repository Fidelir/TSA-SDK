# Local Token Validation

Receiving a `TimeStampToken` from a TSA is only half of RFC 3161. A relying party must verify every token **locally** against a trusted Root CA and revocation evidence — never by trusting the network transport alone.

## The 7 Verification Checks

Every verifier in this repository (the eight SDKs and the Bash CLI) executes the same seven checks in order, records each check in `VerifyResult.checks` (see [json-schema.md](json-schema.md)), and returns `exitCode: 2` (`valid: false`) on any cryptographic, policy, chain, or revocation failure — or `exitCode: 1` on usage, I/O, or network/transport errors. The normative rules are in [sdk-contract.md](sdk-contract.md).

### 1. ASN.1 & CMS Structure
- Parse the input bytes as a DER `TimeStampToken` (CMS `ContentInfo` with `contentType == 1.2.840.113549.1.7.2`, `SignedData`).
- If a raw `TimeStampResp` was passed instead, check `PKIStatus` (`0` or `1`) and unwrap the exact inner `timeStampToken`.
- Enforce strict DER on the whole token and on `TSTInfo`: minimal definite lengths, no trailing bytes, nesting depth ≤ 32, canonical `BOOLEAN`/`INTEGER`, sorted `SET` elements (`Non-DER encoding: <reason> at offset <n>`). Explicitly encoded DEFAULT values (such as `ordering FALSE`) are tolerated for interoperability with third-party TSAs.
- Confirm `encapContentInfo.eContentType == 1.2.840.113549.1.9.16.1.4` (`id-ct-TSTInfo`), exactly one `SignerInfo`, decode `TSTInfo`, and require a canonical `genTime` (`YYYYMMDDHHMMSS[.f+]Z`, no trailing zero in the fraction).

### 2. CMS Signature & `ESSCertIDv2` Signer Binding
- Locate the TSU signer certificate matching `SignerInfo.sid` (`issuerAndSerialNumber` with a byte-exact issuer, or `subjectKeyIdentifier`) inside `SignedData.certificates`.
- Accept only SHA-256/384/512 digests; the signature algorithm must match the key type (RSA 2048–8192 bits, or ECDSA P-256/384/521) and, when hash-bound, the `digestAlgorithm`.
- Require exactly one `content-type` (`id-ct-TSTInfo`), `message-digest` and `signing-certificate-v2` signed attribute, each single-valued, and confirm `message-digest` matches the digest of the raw `TSTInfo` DER bytes in constant time.
- Verify the RSA PKCS#1 v1.5 or ECDSA signature over the DER-encoded signed attributes (`SET OF Attribute`, which must be sorted) using the TSU public key.
- Verify the `signing-certificate-v2` attribute (OID `1.2.840.113549.1.9.16.2.47`, RFC 5035): its first `ESSCertIDv2` must match the signer certificate (hash and, if present, `issuerSerial`), and every further entry must match a certificate embedded in the token.

### 3. `messageImprint` Integrity
- Inspect `TSTInfo.messageImprint.hashAlgorithm` and accept strong digests (`SHA-256`, `SHA-384`, or `SHA-512`).
- Compute the matching digest locally over the caller's `data` bytes or `stream` (CLI: `--file` / `--text`), or take the caller's precomputed `digest` (which must use the same algorithm), and compare against `hashedMessage` in constant time.

### 4. Policy OID and Nonce
- Verify `TSTInfo.policy` equals the expected policy OID (`0.4.0.2023.1.1` by default).
- When `--nonce <hex>` is provided, verify `TSTInfo.nonce` is present and equals the expected integer. (Nonce verification prevents replay attacks during live issuance; for archived tokens verified later, `--nonce` is optional.)

### 5. TSU Certificate Profile & Validity Window (RFC 3161 §2.3)
- Verify `BasicConstraints` has `cA = false` (or is absent; must never be a CA).
- Verify `KeyUsage` (when present) includes `digitalSignature` or `contentCommitment`/`nonRepudiation`.
- Verify `ExtendedKeyUsage` is marked **critical** and contains **only** `id-kp-timeStamping` (`1.3.6.1.5.5.7.3.8`).
- Verify `genTime` falls within `[TSU.notBefore, TSU.notAfter]`.

### 6. Multi-Level X.509 Certificate Chain
- Load the trust anchor (`--ca root.cer`), or auto-fetch `https://trust.fidelir.com/cer/root.cer` and enforce its pinned **SPKI SHA-256** (`5ca9772d54a693cb7cbe9f44339b9d133b38cb3897c3ba1217f4438460f10dfd`) before trusting it.
- Verify the trust anchor is self-signed, valid at `genTime`, has `BasicConstraints cA = true`, and permits `keyCertSign`.
- Build a chain `TSU -> [0..8 Intermediate CAs] -> Root CA` depth-first at `genTime` (names compared byte-exact), validating every CA's `BasicConstraints`, `pathLenConstraint`, `keyCertSign`, validity at `genTime`, and RSA/ECDSA signatures (SHA-256/384/512 only), and identify the TSU's direct issuing CA (`issuerCert`). A candidate that fails is skipped and the search continues, so decoy, expired or cross-certificates cannot abort a valid path.
- Intermediate certificates are read from `SignedData.certificates`. In online mode (disabled when an offline CRL is supplied), every verifier also performs bounded, redirect-free AIA `caIssuers` retrieval (DER, PEM bundle or `.p7c`; 2 MiB cap, up to 4 fetches) if an intermediate is omitted from the token, subject to the network policy below. If the chain cannot be built because an AIA fetch failed in transport, the result is `exitCode: 1` (`transport`/`certChain`).

### 7. Revocation Status (AIA OCSP-First with Transport-Only CDP CRL Fallback)
1. **Offline CRL mode (`offlineCrl` / `--offline-crl <path>`):** validates the TSU serial strictly against the supplied CRL (an unreadable file is exit `1` in the CLI and drivers) with no OCSP or AIA requests. Adding `offline` / `--offline` forbids the network entirely, so a local trust anchor (`ca` / `--ca`) is then required too.
2. **OCSP-first (default online mode):**
   - Resolves the OCSP responder URL from `--ocsp-url`, or dynamically from the TSU certificate's **Authority Information Access (AIA)** `id-ad-ocsp` extension (falling back to `https://trust.fidelir.com/ocsp/root` if absent or blocked by the network policy).
   - Builds an RFC 6960 `OCSPRequest` for the TSU certificate against `issuerCert` (SHA-1 `CertID`) and sends HTTP `POST` (redirects disabled, HTTP 200 only, 2 MiB cap).
   - Verifies `responseStatus == successful (0)`, extracts `BasicOCSPResponse`, matches `ResponderID` (`byName` or `byKey`) to `issuerCert` or an embedded delegated responder certificate issued by `issuerCert` with current validity, `digitalSignature` KeyUsage, `id-kp-OCSPSigning` EKU (`1.3.6.1.5.5.7.3.9`), and `id-pkix-ocsp-nocheck` (`1.3.6.1.5.5.7.48.1.5`).
   - Verifies the `BasicOCSPResponse` signature (rejecting SHA-1), matches **all four fields** of `CertID` (`hashAlgorithm`, `issuerNameHash`, `issuerKeyHash`, `serialNumber`), requires `nextUpdate` to be present, checks freshness (`thisUpdate <= now + 5m`, `now - 5m <= nextUpdate`), and asserts `certStatus == good`.
   - **Failure without CRL fallback (exit `2`):** `revoked`, `unknown`, expired OCSP response, missing `nextUpdate`, invalid signature, `ResponderID`/`CertID` mismatch, or non-successful OCSP responder status.
3. **Transport-only CRL fallback:**
   - Triggered **only** when OCSP fails due to a network/HTTP transport error (connection failure, timeout, non-200 HTTP status, or size limit).
   - Resolves the CRL URL from `--crl-url`, or dynamically from the TSU certificate's **CRL Distribution Points (CDP)** extension (falling back to `https://trust.fidelir.com/crl/root.crl` if absent or blocked by the network policy), with redirects disabled, HTTP 200 only, and a 10 MiB cap.
   - Verifies `crl.issuer == issuerCert.subject`, `issuerCert` has `cRLSign`, RSA/ECDSA signature (SHA-256/384/512 only), rejects Delta CRLs (`2.5.29.27`) and scope-restricted `IssuingDistributionPoint` (`2.5.29.28`, except `onlyContainsUserCerts`), requires `nextUpdate` to be present and fresh, and confirms the TSU serial number is not listed in `revokedCertificates`.

## Network Policy for Certificate URLs

AIA caIssuers, AIA OCSP and CRL Distribution Point URLs come from certificates and are therefore attacker-influenced. Before fetching one, every verifier requires the `https` scheme (unless `allowHttp` / `--allow-http`) and a public destination: an IP literal, or every address the host resolves to, must not be loopback, RFC 1918, CGNAT, link-local, unspecified, multicast, reserved, benchmarking, IETF-protocol, IPv6 ULA/link-local/site-local, or an IPv4-mapped form of these (unless `allowPrivateNetwork` / `--allow-private-network`). A blocked URL is skipped with the warning `Skipped <kind> URL <url>: <reason>` and the verifier falls back to the Fidelir default. URLs the caller configures (`tsaUrl`, `ocspUrl`, `crlUrl`) are trusted and only need an `http`/`https` scheme.

## Exit Codes

| Exit code | Meaning |
|---|---|
| `0` | All checks passed (or timestamp successfully issued) |
| `1` | Usage error, missing/unreadable input or CRL file, or HTTP/network transport failure |
| `2` | Cryptographic, policy, imprint, chain, or revocation verification failure |
