# RFC 3161 Overview & Fidelir TSA Profile

## What RFC 3161 Proves

An RFC 3161 Time-Stamp Token (`TST`) is a cryptographically signed statement from a Time-Stamp Authority (`TSA`) asserting that a specific hash (`messageImprint`) existed at or before `genTime`.

Because only the cryptographic hash of the data is submitted, the TSA never sees the document content. Even if a file is confidential, you can prove its existence at a specific UTC timestamp without disclosing it.

## Protocol Flow

1. **Hash locally:** Compute `digest = SHA-256(data)` (or `SHA-384` / `SHA-512`) on the client.
2. **Build `TimeStampReq` (DER):**
   ```asn1
   TimeStampReq ::= SEQUENCE {
       version         INTEGER { v1(1) },
       messageImprint  MessageImprint,        -- SHA-256/384/512 OID + digest
       reqPolicy       TSAPolicyId OPTIONAL,  -- 0.4.0.2023.1.1
       nonce           INTEGER OPTIONAL,      -- unique random 64-bit positive integer
       certReq         BOOLEAN DEFAULT FALSE  -- set TRUE to embed TSU + Root certs
   }
   ```
3. **Send HTTP POST:**
   - URL: `https://trust.fidelir.com/tsa`
   - Method: `POST` (non-POST requests receive HTTP `418`)
   - Header: `Content-Type: application/timestamp-query`
   - Body: DER-encoded `TimeStampReq`
4. **Receive `TimeStampResp` (DER):**
   - HTTP `200`, `Content-Type: application/timestamp-reply`
   - Note: RFC 3161 rejections (for example `badAlg` or `unacceptedPolicy`) are also returned as HTTP `200` with a non-zero `PKIStatus`. Always check `status.status` (`0` = `granted`, `1` = `grantedWithMods`).
   ```asn1
   TimeStampResp ::= SEQUENCE {
       status          PKIStatusInfo,
       timeStampToken  TimeStampToken OPTIONAL
   }
   ```
5. **Extract and store `TimeStampToken`:**
   - `timeStampToken` is a CMS `ContentInfo` (`SignedData`, OID `1.2.840.113549.1.7.2`) whose `encapContentInfo` has content type `id-ct-TSTInfo` (`1.2.840.113549.1.9.16.1.4`).
   - Saving the extracted `TimeStampToken` (`.tst`) produces the exact artifact embedded in PAdES / CAdES / XAdES signatures and accepted by `openssl ts -verify -token_in`.

## Fidelir Trust Services TSA Profile

Aligned with the published [Fidelir TSA Practice Statement](https://trust.fidelir.com/tsa-ps/):

| Property | Value |
|---|---|
| Endpoint | `https://trust.fidelir.com/tsa` |
| Policy OID | `0.4.0.2023.1.1` (ETSI EN 319 421 BTSP — non-qualified) |
| Supported digests | `SHA-256`, `SHA-384`, `SHA-512` (examples use `SHA-256`) |
| `genTime` | UTC `GeneralizedTime` with millisecond fractional seconds |
| `accuracy` | `10 ms` (stratum-1 NTP clock source) |
| `ordering` | `false` (not asserted) |
| `nonce` | Echoed verbatim when present in `TimeStampReq` |
| Signing key | RSA 4096-bit with `sha256WithRSAEncryption` |
| Signer binding | CMS `SigningCertificateV2` (`1.2.840.113549.1.9.16.2.47`, `ESSCertIDv2`) |
| TSU certificate | `https://trust.fidelir.com/cer/tsa.cer` (`CA:FALSE`, critical EKU `id-kp-timeStamping`) |
| Issuing Root CA | `https://trust.fidelir.com/cer/root.cer` (`Fidelir Trust Services Root CA`) |
| Revocation | Root OCSP (`POST https://trust.fidelir.com/ocsp/root`) and Root CRL (`https://trust.fidelir.com/crl/root.crl`) |

### Error Handling Notes

- Requesting a policy OID other than `0.4.0.2023.1.1` returns `rejection` with `unacceptedPolicy`.
- Requesting an unsupported hash (such as SHA-1 or MD5) returns `rejection` with `badAlg`.
- Sending critical unknown extensions returns `rejection` with `unacceptedExtension`.
- If the TSU loses stratum-1 clock sync, the responder refuses to sign and returns `timeNotAvailable`.
