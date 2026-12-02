# Fidelir Public TSA — Embeddable RFC 3161 SDK Kit

Embeddable RFC 3161 timestamping and hardened local verification libraries for the public **Fidelir Trust Services** Time-Stamp Authority (`https://trust.fidelir.com/tsa`), in eight languages, plus a standalone Bash command-line tool.

- **Stateless, in-memory operation** — the SDKs perform no filesystem access and do not read environment variables. `stamp` and `verify` accept byte arrays (`data`, `token`, `ca`, `offlineCrl`), a caller-managed stream, or a precomputed digest, and return result objects; reading and writing files remains the responsibility of the calling application. Failures are reported in the result objects rather than raised as exceptions, and the SDKs produce no console output.
- **No API keys or registration** — the timestamping endpoint is a public RFC 3161 HTTP POST service.
- **Privacy** — the document digest (SHA-256, SHA-384 or SHA-512) is computed locally; only the digest is transmitted to the TSA, never the document itself.
- **Strict local verification** — every implementation independently enforces strict DER, CMS SignedData (RSA 2048–8192 / ECDSA P-256/384/521, SHA-256/384/512 only), `ESSCertIDv2`, `messageImprint`, nonce, policy OID, the RFC 3161 §2.3 TSU certificate profile, depth-first X.509 path building to the trust anchor (SPKI-pinned when auto-fetched), and TSU revocation (OCSP first, CRL fallback on transport failure, or an offline CRL).
- **Conservative networking by default** — URLs taken from certificates must be `https` and resolve to public addresses (opt-in `allowHttp` / `allowPrivateNetwork`); no redirects, no proxies, size and time limits on every response; HTTP is pluggable through a `transport` function.
- **Cross-language consistency** — all implementations follow one normative contract and produce identical normalized JSON, verified by a 159-case conformance test corpus ([SDK contract](docs/sdk-contract.md)).

> **Service classification:** Fidelir Trust Services TSA operates under ETSI EN 319 421 Best Practices Time-Stamp Policy (**BTSP**, OID `0.4.0.2023.1.1`). Issued tokens are **non-qualified** RFC 3161 electronic time-stamp tokens. See the [TSA Practice Statement](https://trust.fidelir.com/tsa-ps/) for full legal and technical terms.

---

## Public Endpoints & Trust Materials

| Material | URL |
|---|---|
| RFC 3161 TSA endpoint (`POST`) | `https://trust.fidelir.com/tsa` |
| TSA Policy OID (ETSI EN 319 421 BTSP) | `0.4.0.2023.1.1` |
| Root CA certificate (DER) | `https://trust.fidelir.com/cer/root.cer` |
| Root CA SPKI SHA-256 Pin | `5ca9772d54a693cb7cbe9f44339b9d133b38cb3897c3ba1217f4438460f10dfd` |
| TSU signing certificate (DER) | `https://trust.fidelir.com/cer/tsa.cer` |
| Root OCSP responder (`POST`, RFC 6960) | `https://trust.fidelir.com/ocsp/root` |
| Root CRL (DER) | `https://trust.fidelir.com/crl/root.crl` |
| TSA Practice Statement | `https://trust.fidelir.com/tsa-ps/` |
| Trust Services Catalogue | `https://trust.fidelir.com/about/` |

---

## Repository Structure

```text
.
├── .github/workflows/  # Per-language CI (offline corpus + live) and the cross-language parity/interop workflow
├── docs/               # sdk-contract (normative), json-schema, token-validation, rfc3161-overview, getting-started
├── python/             # Python >= 3.10 (src/fidelir_tsa; cryptography + asn1crypto)
├── nodejs/             # Node.js >= 20 ESM (src/*.js, index.js; no dependencies)
├── go/                 # Go >= 1.23 package tsa (standard library only)
├── rust/               # Rust 2021 library crate (RustCrypto + ureq)
├── csharp/             # .NET >= 8 library (no dependencies)
├── java/               # Java >= 21 library (JDK only)
├── php/                # PHP >= 8.2 PSR-4 library (ext-curl, ext-openssl)
├── powershell/         # PowerShell >= 7.4 module FidelirTsa
├── tools/cli-bash/     # Standalone Bash CLI (not an SDK): fidelir-tsa + lib/*.sh
├── tests/              # Cross-language test suite, conformance corpus and command-line test drivers
└── test-vectors/
```

---

## Installation

The SDKs in this kit are verified against the Fidelir TSA service profile. They are distributed **as source from this Git repository** and are not published to package registries (PyPI, npm, NuGet, Maven Central, …). Clone the repository and consume the package for your language from the checkout:

```bash
git clone https://github.com/fidelir/tsa-sdk.git
cd tsa-sdk
```

| Language | From your own project |
|---|---|
| Python ≥ 3.10 | `python -m pip install ./python` (dependencies: `cryptography`, `asn1crypto`) |
| Node.js ≥ 20 | `npm install ./nodejs` — then `import { stamp, verify } from 'fidelir-tsa-sdk'` (no dependencies) |
| Go ≥ 1.23 | `go get github.com/fidelir/tsa-sdk/go@v1.0.0` (standard library only) |
| Rust 2021 | add `fidelir-tsa = { git = "https://github.com/fidelir/tsa-sdk", tag = "v1.0.0" }` to `Cargo.toml` |
| C# / .NET ≥ 8 | `dotnet add reference ../tsa-sdk/csharp/FidelirTsa.csproj` |
| Java ≥ 21 | `mvn -f java/pom.xml install` — then depend on `com.fidelir:fidelir-tsa:1.0.0` |
| PHP ≥ 8.2 | Composer path repository: `"repositories": [{ "type": "path", "url": "../tsa-sdk/php" }]`, then `composer require fidelir/tsa-sdk` — or, without Composer, `require_once 'php/src/FidelirTsa.php'` |
| PowerShell ≥ 7.4 | `Import-Module ./powershell/FidelirTsa.psd1` from the clone root |

Notes:

- The Go module lives in the `go/` subdirectory and is versioned with `go/`-prefixed tags (`go/v1.0.0`); `go get …@v1.0.0` resolves them. For a local checkout use `replace github.com/fidelir/tsa-sdk/go => ../tsa-sdk/go`.
- Rust from a local checkout: `fidelir-tsa = { path = "../tsa-sdk/rust" }`.
- The Bash CLI (`tools/cli-bash/fidelir-tsa`) needs no installation: run it from the checkout.

## Embedding (SDK Usage)

Each SDK exposes `stamp` and `verify`. `stamp` returns the DER token in `tokenDer` (never serialized unless `tokenBase64` is requested); `verify` always returns a `VerifyResult` with `valid`, `exitCode`, ordered `checks`, `warnings` and `error`. Options and defaults are listed in [docs/sdk-contract.md](docs/sdk-contract.md).

### Python
```python
from fidelir_tsa import stamp, verify

sr = stamp(data=b"contract-v1")
assert sr.ok, sr.to_json()
with open("contract.tst", "wb") as f:   # file I/O stays in the application
    f.write(sr.token_der)

vr = verify(token=sr.token_der, data=b"contract-v1", nonce=sr.nonce)
print(vr.to_json())
```

### Node.js
```js
import { stamp, verify, verifyResultToJson } from 'fidelir-tsa-sdk';

const payload = Buffer.from('contract-v1');
const sr = await stamp({ data: payload });
const vr = await verify({ token: sr.tokenDer, data: payload, nonce: sr.nonce });
console.log(verifyResultToJson(vr));
```

### Go
```go
import "github.com/fidelir/tsa-sdk/go/tsa"

ctx := context.Background()
payload := []byte("contract-v1")
sr := tsa.Stamp(ctx, tsa.StampOptions{Input: tsa.Input{Data: payload}})
vr := tsa.Verify(ctx, tsa.VerifyOptions{
    Token: sr.TokenDER,
    Input: tsa.Input{Data: payload},
    Nonce: sr.Nonce,
})
out, _ := vr.JSON()
fmt.Println(string(out))
```

### Rust
```rust
use fidelir_tsa::{stamp, verify, StampOptions, VerifyOptions};

let payload = b"contract-v1";
let sr = stamp(StampOptions { data: Some(payload), ..Default::default() });
let vr = verify(VerifyOptions {
    token: sr.token_der.as_deref(),
    data: Some(payload),
    nonce: sr.nonce.as_deref(),
    ..Default::default()
});
println!("{}", vr.to_json());
```

### C# (.NET 8+)
```csharp
using Fidelir.Tsa;

byte[] payload = "contract-v1"u8.ToArray();
StampResult sr = await FidelirTsa.StampAsync(new StampOptions { Data = payload });
VerifyResult vr = await FidelirTsa.VerifyAsync(new VerifyOptions
{
    Token = sr.TokenDer,
    Data = payload,
    Nonce = sr.Nonce,
});
Console.WriteLine(vr.ToJson());
```

### Java (21+)
```java
import com.fidelir.tsa.*;

byte[] payload = "contract-v1".getBytes(java.nio.charset.StandardCharsets.UTF_8);
var so = new Models.StampOptions();
so.data = payload;
Models.StampResult sr = FidelirTsa.stamp(so);

var vo = new Models.VerifyOptions();
vo.token = sr.tokenDer;
vo.data = payload;
vo.nonce = sr.nonce;
System.out.println(FidelirTsa.verify(vo).toJson());
```

### PHP (8.2+)
```php
require 'vendor/autoload.php';   // Composer (path repository, see Installation); without Composer: require_once 'php/src/FidelirTsa.php'
use Fidelir\Tsa\FidelirTsa;

$sr = FidelirTsa::stamp(['data' => 'contract-v1']);
$vr = FidelirTsa::verify(['token' => $sr->tokenDer, 'data' => 'contract-v1', 'nonce' => $sr->nonce]);
echo $vr->toJson(), "\n";
```

### PowerShell (7.4+)
```powershell
Import-Module ./powershell/FidelirTsa.psd1
$bytes = [System.Text.Encoding]::UTF8.GetBytes('contract-v1')
$sr = Invoke-FidelirStamp -Data $bytes
$vr = Test-FidelirTimestamp -Token $sr.tokenDer -Data $bytes -Nonce $sr.nonce
ConvertTo-FidelirJson $vr
```

A custom `-Transport` is a scriptblock that receives the request object (`Method`, `Url`, `Body`, `ContentType`, `MaxBytes`, `TimeoutSec`) and returns the response body as `,$bytes` (the leading comma stops PowerShell from unrolling the byte array).

### Network policy and transport

`verify` treats URLs found in certificates (AIA caIssuers, AIA OCSP, CRL distribution points) as untrusted: a URL that is not `https`, or whose host is or resolves to a loopback, private, link-local, CGNAT, multicast or otherwise non-public address, is skipped with a `Skipped <kind> URL <url>: <reason>` warning, and OCSP/CRL fall back to the Fidelir defaults. `allowHttp` and `allowPrivateNetwork` relax this for internal PKIs. URLs you pass yourself (`tsaUrl`, `ocspUrl`, `crlUrl`) are trusted configuration. Supply a `transport` function to route HTTP through a proxy, mTLS client or test double; it must return the body of a `200` response and fail on anything else.

---

## Bash CLI (`tools/cli-bash`)

`tools/cli-bash/fidelir-tsa` is a standalone command-line tool, not an SDK: it has no in-process API and is not part of the SDK output-parity comparison, but it implements the same verification rules and JSON documents and must meet every corpus expectation. It needs Bash 3.2+, OpenSSL (1.1.1+/3.x; LibreSSL on macOS), curl, POSIX awk and `od`; DNS checks for the network policy use `getent` (or `dscacheutil` on macOS).

```bash
STAMP_JSON=$(tools/cli-bash/fidelir-tsa stamp --file test-vectors/sample.bin --out /tmp/token.tst)
NONCE=$(printf '%s' "$STAMP_JSON" | jq -r '.nonce')
tools/cli-bash/fidelir-tsa verify --token /tmp/token.tst --file test-vectors/sample.bin --nonce "$NONCE" \
  | jq '{valid, serial, revocation: .revocation.method}'
```

DER is decoded by a strict awk-based parser; OpenSSL is used only for digests and primitive signature operations, while chain building, ESS, OCSP and CRL processing are implemented by the CLI itself. curl runs with `-q --proto =http,https --max-redirs 0 --noproxy '*'` and time/size limits, certificate URLs are pinned to the address that passed the network policy (`--resolve`), and temporary files are kept in a private `mktemp -d` directory (`umask 077`) removed on exit or signal. `--out` is written atomically.

---

## Command-Line Test Drivers

The SDKs are libraries and ship no executables. The drivers in `tests/harness/<lang>/` exist for testing only: they perform all file I/O, call the SDKs by path, and share one command-line contract with the Bash CLI:

- `stamp (--file | --text | --digest) [--out token.tst] [--hash sha256|sha384|sha512] [--tsa-url URL] [--policy OID] [--include-token-base64]`
- `verify --token PATH (--file | --text | --digest) [--nonce HEX] [--policy OID] [--ca PATH] [--ocsp-url URL] [--crl-url URL] [--offline-crl PATH] [--offline] [--allow-http] [--allow-private-network]`
- One JSON object on stdout; exit `0` = ok/valid, `1` = usage/I/O/transport error, `2` = cryptographic/policy/chain/revocation failure. Input files are capped at 16 MiB; `--out` is written atomically.

`tests/run_suite.py` builds and runs the drivers. For manual experiments:

```bash
python3 tests/harness/python/cli.py stamp --file test-vectors/sample.bin --out /tmp/token.tst
node tests/harness/nodejs/cli.mjs stamp --file test-vectors/sample.bin --out /tmp/token.tst
php tests/harness/php/cli.php stamp --file test-vectors/sample.bin --out /tmp/token.tst
pwsh -File tests/harness/powershell/cli.ps1 stamp --file test-vectors/sample.bin --out /tmp/token.tst
(cd tests/harness/go && go run . stamp --file ../../../test-vectors/sample.bin --out /tmp/token.tst)
(cd tests/harness/rust && cargo run --quiet -- stamp --file ../../../test-vectors/sample.bin --out /tmp/token.tst)
dotnet run --project tests/harness/csharp -- stamp --file test-vectors/sample.bin --out /tmp/token.tst
(cd tests/harness/java && mvn -q package && java -jar target/fidelir-tsa-harness.jar stamp --file ../../../test-vectors/sample.bin --out /tmp/token.tst)
```

---

## Testing & CI/CD

See [tests/README.md](tests/README.md). Each language has a workflow with an offline job (contract checks and the conformance corpus against a local test PKI) and a live job against `trust.fidelir.com`; `ci-interop.yml` runs cross-language output parity on every push and pull request.

```bash
pip install -r tests/requirements.txt
python3 tests/run_suite.py --lang python --suite unity,corpus --no-live-corpus   # offline
python3 tests/run_suite.py --lang all --suite all                                # everything
```

---

## Documentation

- [Contributing](CONTRIBUTING.md) — development setup, test suite, pull-request and release rules.
- [SDK Contract](docs/sdk-contract.md) — normative API, network policy, transport, strict DER, chain and revocation rules, output formatting.
- [JSON Result Schema](docs/json-schema.md) — `StampResult`, `VerifyResult`, `checks`, `revocation`, `error`.
- [Getting Started](docs/getting-started.md) — first stamp and verification, pinning the Root CA, OpenSSL cross-check.
- [RFC 3161 Overview](docs/rfc3161-overview.md) — protocol flow, ASN.1 structures, Fidelir TSA profile.
- [Token Validation](docs/token-validation.md) — the 7 verification checks, OCSP-first with CRL fallback, offline CRL mode.

## License

Released under the [MIT License](LICENSE).
