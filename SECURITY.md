# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in this SDK kit or in the
Fidelir Trust Services TSA endpoint, please report it through the
coordinated vulnerability disclosure process below.

- **Security contact:** `soc@fidelir.com`
- **security.txt:** https://fidelir.com/.well-known/security.txt
- **OpenPGP encryption key:** https://fidelir.com/.well-known/pgp-key-soc.txt
- **Disclosure policy:** https://fidelir.com/csirt/cve-policy.txt
- **CSIRT description (RFC 2350):** https://fidelir.com/csirt/rfc2350.txt

Please encrypt sensitive reports with our `soc@fidelir.com` OpenPGP key.

## Supported Versions

| Version | Supported |
|---|---|
| 1.x (latest release) | Yes — security fixes are applied to the latest 1.x release |
| < 1.0 | No public releases |

Fixes land on `main` and are released as a new tagged version; there are no
long-term support branches.

## Security Model of the SDKs and CLI

- **Hash-only submission:** All clients compute SHA-256 (or SHA-384 / SHA-512)
  locally and send only the digest (`MessageImprint`) to the TSA endpoint.
  Source documents never leave your machine.
- **No local storage:** The eight SDKs perform no filesystem access: they do not
  open, create or stat files, do not use temporary files or the working
  directory, do not read environment variables, and hold no global mutable
  state. Inputs and outputs are byte arrays, caller-managed streams or digests;
  file handling remains the responsibility of the calling application (see
  [docs/sdk-contract.md](docs/sdk-contract.md) §1).
- **No credentials or telemetry:** No API keys, registration, or third-party
  analytics.
- **Hardened HTTP transport:** The built-in transports refuse redirects, ignore
  environment proxies, require HTTP `200`, enforce timeouts, and cap response
  sizes (2 MiB for TSA/CA/OCSP, 10 MiB for CRL, at most 4 AIA fetches). A
  caller-supplied `transport` gets the same `maxBytes`, which the SDK re-checks.
- **Network policy for certificate URLs:** AIA and CRL Distribution Point URLs
  are attacker-influenced. They must be `https` and resolve only to public
  addresses (loopback, private, CGNAT, link-local, multicast, reserved and
  IPv4-mapped forms are blocked); blocked URLs are skipped with a warning.
  `allowHttp` / `allowPrivateNetwork` relax this for internal PKIs.
- **DNS rebinding defence:** The built-in transports dial the exact addresses
  that passed the network policy (TLS server name and `Host` header keep the
  URL host), so DNS cannot change between the policy check and the connection.
  A caller-supplied `transport` receives the validated addresses in the
  request (`pinnedAddresses`) and must honour them itself; re-resolving the
  host inside a custom transport reopens the rebinding window.
- **Strict parsing:** Tokens and `TSTInfo` must be strict DER (minimal lengths,
  depth ≤ 32, sorted SETs, no trailing data); RSA keys are limited to
  2048–8192 bits and only SHA-256/384/512 are accepted.
- **Local cryptographic verification:** Every verifier checks the CMS signature
  (RSA & ECDSA), `ESSCertIDv2` signer binding, `MessageImprint`, TSA policy OID,
  optional anti-replay `nonce`, the RFC 3161 §2.3 TSU certificate profile
  (`CA:FALSE`, KeyUsage, critical-only `id-kp-timeStamping` EKU), a depth-first
  X.509 chain to the trust anchor, and TSU revocation status (OCSP with
  transport-only CRL fallback, or an offline CRL).
- **Trust anchor pinning:** When no `ca` is supplied, verifiers fetch the Root CA
  and enforce the pinned Fidelir Trust Services Root CA SPKI SHA-256
  (`5ca9772d54a693cb7cbe9f44339b9d133b38cb3897c3ba1217f4438460f10dfd`). For
  production deployments, pin a local copy of `root.cer` (`ca` / `--ca`); with
  an offline CRL and `offline` / `--offline` no network request is made at all.
- **Bash CLI (`tools/cli-bash`):** curl runs with a protocol allow-list, no
  redirects, no proxies and size/time limits; certificate URLs are pinned to the
  address that passed the network policy (`--resolve`); scratch files live in a
  private `mktemp -d` directory (`umask 077`) removed on exit or signal; `--out`
  is written atomically.
