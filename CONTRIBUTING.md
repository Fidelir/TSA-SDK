# Contributing

Thank you for your interest in the Fidelir TSA SDK kit. The kit is a set of
eight embeddable RFC 3161 SDKs plus a standalone Bash CLI that share one
normative contract; most changes therefore affect behaviour in every language
at once.

## Ground rules

- **One contract, eight implementations.** [docs/sdk-contract.md](docs/sdk-contract.md)
  is normative. A behaviour change starts there and in the test corpus, then
  lands in every SDK in the same pull request. Normalized JSON output,
  `checks` ordering, warning and error texts are byte-identical across
  languages — the corpus enforces this.
- **Stateless, in-memory operation.** SDK code must not touch the filesystem,
  read environment variables, print to the console, or keep global mutable
  state (§1 of the contract). File I/O belongs to the caller.
- **Small dependency footprint.** Several SDKs are deliberately
  zero-dependency. Adding a runtime dependency needs justification in the
  pull request.
- **Security-sensitive paths need extra care.** Strict DER parsing, chain
  building, revocation, and the network policy for certificate-embedded URLs
  (§§4–9) are reviewed against the threat model in [SECURITY.md](SECURITY.md).
  Do not weaken a check to make a test pass; extend the corpus instead.
- Line endings are normalized to LF by `.gitattributes`; the corpus hashes
  sample inputs byte-exactly.

## Development setup

Toolchains: Python ≥ 3.10, Node.js ≥ 20, Go ≥ 1.23, Rust (2021 edition),
.NET ≥ 8, Java ≥ 21, PHP ≥ 8.2, PowerShell ≥ 7.4, and Bash + curl for the CLI.
There is nothing to publish to or fetch from package registries: everything
builds from this checkout.

## Running the tests

The cross-language suite drives every SDK through command-line test drivers
against a synthetic local PKI (the offline corpus needs no network):

```bash
# One language, offline (unity + corpus):
python3 tests/run_suite.py --lang python --suite unity,corpus --no-live-corpus

# Everything, offline:
python3 tests/run_suite.py --lang python,nodejs,go,rust,csharp,java,php,powershell --suite unity,corpus --no-live-corpus

# Native unit tests where they exist:
cd go && go test ./...        # likewise: cargo test, dotnet test, mvn test
```

Live suites (`--suite live,adversarial,sdk,interop`) run against the
production TSA at `https://trust.fidelir.com`. They are gated in CI to pushes
on `main`, scheduled runs, and manual dispatches — they do not run on pull
requests. Run them locally only when you actually changed network-facing
behaviour, and say so in the pull request.

## Pull requests

- Keep commits focused; describe the contract/corpus impact in the PR body.
- All eight SDKs and the corpus must pass offline before review; update
  `CHANGELOG.md` under an `Unreleased` heading for user-visible changes.
- By contributing you agree that your contribution is licensed under the
  MIT License (see [LICENSE](LICENSE)).

## Releases (maintainers)

The kit is distributed as source from this repository only. A release is a
pair of tags on the same commit: the repository tag `vX.Y.Z` and the Go
module tag `go/vX.Y.Z` (required because the Go module lives in `go/`).
Per-language version strings derive from the single `VERSION` source in each
SDK's config; keep them in sync with the tag.
