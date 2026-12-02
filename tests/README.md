# Fidelir TSA SDK Test Suite

Cross-language test runner (v1.0.0) for the eight Fidelir Public TSA SDKs (`python`, `nodejs`, `go`, `rust`, `csharp`, `java`, `php`, `powershell`) and the standalone Bash CLI (`bash`, at `tools/cli-bash/`).

## Layout

- `tests/run_suite.py` — the test runner. Builds and runs each test driver, then executes the suites below.
- `tests/corpus.py` — generates a local test PKI (roots, intermediates, TSU, OCSP responder, CRLs), constructs valid and invalid tokens, runs a local HTTP server, and defines the corpus cases with their expected JSON.
- `tests/harness/<lang>/` — command-line drivers used only by the test suite. Each is a thin `stamp` | `verify` CLI that performs all file I/O and calls the SDK in `<lang>/` by path (`go.mod` `replace`, Cargo `path` dependency, `ProjectReference`, Maven `build-helper` source root, PHP/PowerShell/Python/Node direct import). SDK artifacts contain no entry point; the `unity/sdk-no-entrypoint` check enforces this. The Bash CLI is driven directly through `tools/cli-bash/fidelir-tsa`.

## Suites

| Suite | Description |
|---|---|
| `unity` | Offline contract checks: unified `stamp`/`verify` CLI, `-h`/`--help` (exit 0), JSON error on unknown subcommand/flag (`category=usage`, `step=cli`), `--flag=value` form, version `1.0.0` alignment, source layout, no entrypoint and no filesystem/environment access in SDK sources, clean UTF-8 JSON. |
| `corpus` | The conformance and negative-test corpus on the local test PKI ([docs/sdk-contract.md](../docs/sdk-contract.md)): strict DER, CMS/ESS rules, chain building, OCSP/CRL, network policy (every blocked address range), transport limits, and input/output formatting. Every language must meet each case's expectations, and the eight SDKs must also produce identical normalized JSON (cross-language parity). The Bash CLI meets every expectation but is excluded from parity. A few cases use the live TSA; `--no-live-corpus` skips them. |
| `live` | Live RFC 3161 stamping and verification against `https://trust.fidelir.com/tsa`: `--text`, `--file` (SHA-256/384/512), `--text ""`, `--include-token-base64`, OCSP verification, `--offline-crl` verification, and canonical JSON schema checks. |
| `adversarial` | Negative tests applied to a live token: tampered data (`messageImprint`), wrong nonce and policy (`policyAndNonce`), malformed token (`structure`), untrusted CA (`certChain`), missing file (`io`, exit 1), OCSP outage → CRL fallback (`fallbackUsed=true`). |
| `sdk` | Library API tests using byte inputs and outputs without filesystem access. Live calls for Python, Node.js, PHP and PowerShell; Go, Rust, C# and Java run their native unit tests (`go test`, `cargo test`, `dotnet test`, `mvn test`). |
| `interop` | Cross-language matrix: tokens stamped by each language verified offline (`--ca`, `--offline-crl`, `--offline`) by every other. |

## Usage

```bash
pip install -r tests/requirements.txt

# Offline: contract checks + corpus for one language (no trust.fidelir.com needed)
python3 tests/run_suite.py --lang python --suite unity,corpus --no-live-corpus

# Corpus parity across all languages
python3 tests/run_suite.py --lang all --suite corpus

# Only corpus cases whose id starts with a prefix
python3 tests/run_suite.py --lang go,rust --suite corpus --case B09,C

# Everything, including live and interop
python3 tests/run_suite.py --lang all --suite all
```

CI (`.github/workflows/`): each `ci-<lang>.yml` runs an offline job (`unity,corpus --no-live-corpus`) and a live job; `ci-bash.yml` also runs ShellCheck and the offline suite on Ubuntu and macOS; `ci-interop.yml` runs corpus parity and the live interop matrix for all languages.
