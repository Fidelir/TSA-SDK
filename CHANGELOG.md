# Changelog

All notable changes to the Fidelir TSA SDK kit are documented here.
This project follows [Semantic Versioning](https://semver.org/).

## [1.0.0] — 2026-12-02

First public release.

- Embeddable RFC 3161 timestamping and local token verification SDKs in
  Python, Node.js, Go, Rust, C#, Java, PHP and PowerShell, plus the
  standalone Bash CLI (`tools/cli-bash/`).
- Stateless design: all inputs and outputs are byte arrays or streams
  processed in memory; the SDKs perform no filesystem access and do not
  read environment variables.
- Hardened local verification: strict DER, CMS signature and
  ESSCertIDv2 binding, `messageImprint`, policy OID, nonce, RFC 3161
  §2.3 TSU certificate profile, X.509 path building to the pinned
  Fidelir Trust Services Root CA, and TSU revocation (OCSP first, CRL
  fallback, or offline CRL).
- Network policy for certificate URLs: HTTPS and public addresses only
  by default, no redirects, no proxies, capped responses. The addresses
  that pass the policy are pinned for the connection (DNS rebinding
  defence); custom transports receive them as `pinnedAddresses`.
- Distributed as source from the Git repository (no package-registry
  publication); the Go module is `github.com/fidelir/tsa-sdk/go`,
  versioned with `go/`-prefixed tags.
- Cross-language contract: every implementation produces identical
  normalized JSON, verified by the conformance test corpus in `tests/`
  against a local test PKI.
