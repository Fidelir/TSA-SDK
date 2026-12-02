#!/usr/bin/env python3
"""
Fidelir Public TSA — Unified Cross-Language QA & CI Test Suite.

Suites:
    unity        offline contract checks (CLI contract, version, layout, no entrypoint, no filesystem access in SDKs)
    live         stamp & verify against https://trust.fidelir.com
    adversarial  negative checks against a live token
    corpus       adversarial/differential corpus on a local synthetic PKI (docs/sdk-contract.md); the bash CLI
                 (tools/cli-bash) must meet every case expectation but is excluded from SDK output parity
    sdk          in-memory library API tests
    interop      cross-language token verification matrix

Examples:
    python3 tests/run_suite.py --lang python --suite unity,corpus,sdk
    python3 tests/run_suite.py --lang all --suite all
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

TSA_ROOT = Path(__file__).resolve().parent.parent
HARNESS_ROOT = TSA_ROOT / "tests" / "harness"
sys.path.insert(0, str(Path(__file__).resolve().parent))

ALL_LANGS = ["python", "nodejs", "go", "rust", "csharp", "java", "php", "powershell", "bash"]
SDK_LANGS = [l for l in ALL_LANGS if l != "bash"]
ALL_SUITES = ["unity", "live", "adversarial", "corpus", "sdk", "interop"]
VERSION = "1.0.0"

DEFAULT_CA_URL = "https://trust.fidelir.com/cer/root.cer"
DEFAULT_CRL_URL = "https://trust.fidelir.com/crl/root.crl"
DEFAULT_POLICY = "0.4.0.2023.1.1"

STAMP_REQUIRED_KEYS = {
    "ok", "exitCode", "status", "policy", "hashAlgorithm",
    "imprint", "nonce", "serial", "genTime", "accuracy", "tokenSize", "error",
}
VERIFY_REQUIRED_KEYS = {
    "valid", "exitCode", "serial", "genTime", "policy",
    "hashAlgorithm", "imprint", "nonce", "chainLength",
    "rootSubject", "revocation", "checks", "warnings", "error",
}
CHECK_ORDER = ["structure", "cmsSignature", "messageImprint", "policyAndNonce", "tsuProfile", "certChain", "revocation"]
ALL_7_CHECKS = set(CHECK_ORDER)
GEN_TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")

SDK_SOURCES = {
    "python": ["python/src/fidelir_tsa"],
    "nodejs": ["nodejs/src", "nodejs/index.js"],
    "go": ["go/tsa"],
    "rust": ["rust/src"],
    "csharp": ["csharp/src"],
    "java": ["java/src/main"],
    "php": ["php/src"],
    "powershell": ["powershell/src", "powershell/FidelirTsa.psm1"],
}
SDK_FS_PATTERNS = {
    "python": r"(?<![.\w])open\(|io\.open|\bPath\b|\bos\.(path|remove|makedirs|listdir|stat|getcwd|environ)|read_bytes|write_bytes|tempfile|\bshutil\b",
    "nodejs": r"""['"](node:)?fs(/promises)?['"]|readFile|writeFile|createReadStream|createWriteStream|mkdtemp|process\.env|process\.cwd""",
    "go": r"\bos\.(Open|ReadFile|WriteFile|Create|MkdirAll|Mkdir|Stat|Getwd|Getenv|LookupEnv|TempDir|Remove)|\bioutil\.|path/filepath",
    "rust": r"std::fs|\bfs::|File::|std::env|temp_dir|OpenOptions",
    "csharp": r"\bFile\.|\bDirectory\.|FileStream|FileInfo|\bPath\.|GetEnvironmentVariable|Environment\.CurrentDirectory",
    "java": r"java\.io\.File\b|\bFiles\.|FileInputStream|FileOutputStream|RandomAccessFile|\bPaths\.|Path\.of|System\.getenv|user\.dir",
    "php": r"file_get_contents|file_put_contents|\bfopen\(|\bfile\(|is_file|file_exists|is_readable|\bmkdir\(|tempnam|sys_get_temp_dir|getenv|\$_ENV|\$_SERVER|set_error_handler|ini_set",
    "powershell": r"Get-Content|Set-Content|Out-File|Add-Content|\[(System\.)?IO\.File\]|\[(System\.)?IO\.Directory\]|Get-Location|Set-Location|Test-Path|New-Item|Remove-Item|Join-Path|Resolve-Path|\$env:",
}


class TestRunner:
    def __init__(self, python_bin: str, tsa_url: str = "") -> None:
        self.python_bin = python_bin
        self.tsa_url = tsa_url
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []
        self.built_cmds: dict[str, list[str]] = {}
        self.work_dir = Path(tempfile.mkdtemp(prefix="fidelir-tsa-suite-"))
        self.ca_path: Path | None = None
        self.crl_path: Path | None = None
        self.fake_ca_path: Path | None = None
        self.corpus = None

    def _tsa(self) -> list[str]:
        return ["--tsa-url", self.tsa_url] if self.tsa_url else []

    def cleanup(self) -> None:
        if self.corpus is not None:
            self.corpus.close()
        shutil.rmtree(self.work_dir, ignore_errors=True)

    def ok(self, label: str) -> None:
        self.passed += 1
        print(f"  [PASS] {label}")

    def fail(self, label: str, detail: str) -> None:
        self.failed += 1
        msg = f"{label}: {detail}"
        self.failures.append(msg)
        print(f"  [FAIL] {msg}")

    def check(self, cond: bool, label: str, detail: str = "") -> bool:
        if cond:
            self.ok(label)
            return True
        self.fail(label, detail or "assertion failed")
        return False

    def run_cmd(self, cmd: list[str], cwd: Path | None = None, timeout: int = 90) -> tuple[int, str, str]:
        try:
            p = subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return -1, "", f"timeout after {timeout}s"
        return p.returncode, p.stdout, p.stderr

    @staticmethod
    def parse_json(stdout: str) -> tuple[dict | None, str]:
        s = stdout.strip()
        if not s:
            return None, "empty stdout"
        try:
            obj = json.loads(s)
        except json.JSONDecodeError as e:
            return None, f"invalid JSON: {e} | raw={s[:240]!r}"
        if not isinstance(obj, dict):
            return None, f"expected JSON object, got {type(obj).__name__}"
        return obj, ""

    def prepare_lang(self, lang: str) -> list[str]:
        """Build (if needed) and return the command prefix of the test harness for `lang`."""
        if lang in self.built_cmds:
            return self.built_cmds[lang]
        harness = HARNESS_ROOT / lang
        if lang == "python":
            cmd = [self.python_bin, str(harness / "cli.py")]
        elif lang == "nodejs":
            cmd = ["node", str(harness / "cli.mjs")]
        elif lang == "php":
            cmd = ["php", str(harness / "cli.php")]
        elif lang == "powershell":
            cmd = ["pwsh", "-NoProfile", "-File", str(harness / "cli.ps1")]
        elif lang == "bash":
            cmd = ["bash", str(TSA_ROOT / "tools" / "cli-bash" / "fidelir-tsa")]
        elif lang == "go":
            bin_path = self.work_dir / "fidelir-tsa-harness-go"
            rc, out, err = self.run_cmd(["go", "build", "-o", str(bin_path), "."], cwd=harness, timeout=240)
            if rc != 0:
                raise RuntimeError(f"go harness build failed: {err or out}")
            cmd = [str(bin_path)]
        elif lang == "rust":
            rc, out, err = self.run_cmd(["cargo", "build", "--release", "--quiet"], cwd=harness, timeout=600)
            if rc != 0:
                raise RuntimeError(f"cargo harness build failed: {err or out}")
            cmd = [str(harness / "target" / "release" / "fidelir-tsa-harness")]
        elif lang == "csharp":
            out_dir = self.work_dir / "csharp-harness"
            rc, out, err = self.run_cmd(["dotnet", "build", "-c", "Release", "-o", str(out_dir)], cwd=harness, timeout=240)
            if rc != 0:
                raise RuntimeError(f"dotnet harness build failed: {err or out}")
            cmd = ["dotnet", str(out_dir / "FidelirTsaHarness.dll")]
        elif lang == "java":
            rc, out, err = self.run_cmd(["mvn", "-q", "package", "-DskipTests"], cwd=harness, timeout=300)
            if rc != 0:
                raise RuntimeError(f"mvn harness package failed: {err or out}")
            jar = harness / "target" / "fidelir-tsa-harness.jar"
            if not jar.exists():
                raise RuntimeError(f"expected harness JAR not found: {jar}")
            cmd = ["java", "-jar", str(jar)]
        else:
            raise ValueError(f"Unknown language: {lang}")
        self.built_cmds[lang] = cmd
        return cmd

    def ensure_fixtures(self) -> None:
        if self.ca_path is None:
            self.ca_path = self.work_dir / "root.cer"
            req = urllib.request.Request(DEFAULT_CA_URL, headers={"User-Agent": "fidelir-tsa-suite/1.0"})
            with urllib.request.urlopen(req, timeout=20) as r:
                self.ca_path.write_bytes(r.read())
        if self.crl_path is None:
            self.crl_path = self.work_dir / "root.crl"
            req = urllib.request.Request(DEFAULT_CRL_URL, headers={"User-Agent": "fidelir-tsa-suite/1.0"})
            with urllib.request.urlopen(req, timeout=20) as r:
                self.crl_path.write_bytes(r.read())
        if self.fake_ca_path is None:
            self.fake_ca_path = self.work_dir / "fake_root.pem"
            fake_key = self.work_dir / "fake_root.key"
            rc, _, err = self.run_cmd([
                "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-keyout", str(fake_key), "-out", str(self.fake_ca_path),
                "-days", "10", "-subj", "/CN=Untrusted Fake CA",
            ])
            if rc != 0:
                raise RuntimeError(f"openssl fake CA failed: {err}")

    def ensure_corpus(self):
        if self.corpus is None:
            from corpus import Corpus
            self.corpus = Corpus(self.work_dir)
        return self.corpus

    # ------------------------------------------------------------------
    # 1. UNITY
    # ------------------------------------------------------------------
    def run_unity(self, lang: str) -> None:
        print(f"\n=== [{lang}] Unity Contract Suite ===")
        cmd = self.prepare_lang(lang)

        rc, out, _ = self.run_cmd(cmd + ["--help"])
        self.check(rc == 0 and out.strip() == "", f"{lang}/unity/help", f"rc={rc} stdout={out[:80]!r}")

        rc, out, _ = self.run_cmd(cmd + ["bogus-cmd"])
        obj, jerr = self.parse_json(out)
        self.check(
            rc == 1 and obj is not None and obj.get("valid") is False and obj.get("exitCode") == 1
            and (obj.get("error") or {}).get("category") == "usage" and obj["error"].get("step") == "cli"
            and VERIFY_REQUIRED_KEYS.issubset(obj.keys()) and "\\u0022" not in out,
            f"{lang}/unity/unknown-subcommand", f"rc={rc} jerr={jerr} obj={obj}",
        )

        rc, out, _ = self.run_cmd(cmd + ["stamp", "--unknown-flag", "123"])
        obj, jerr = self.parse_json(out)
        self.check(
            rc == 1 and obj is not None and obj.get("ok") is False and obj.get("exitCode") == 1
            and (obj.get("error") or {}).get("category") == "usage" and obj["error"].get("step") == "cli"
            and STAMP_REQUIRED_KEYS.issubset(obj.keys()),
            f"{lang}/unity/stamp-unknown-flag", f"rc={rc} jerr={jerr} obj={obj}",
        )

        missing = self.work_dir / "unity-missing.tst"
        rc, out, _ = self.run_cmd(cmd + ["verify", f"--token={missing}", "--text=abc", "--policy=0.4.0.2023.1.1"])
        obj, jerr = self.parse_json(out)
        self.check(
            rc == 1 and obj is not None and obj.get("valid") is False
            and (obj.get("error") or {}).get("category") == "io" and str(missing) in obj["error"].get("message", ""),
            f"{lang}/unity/equals-form", f"rc={rc} jerr={jerr} obj={obj}",
        )

        version_checks = {
            "python": [("python/src/fidelir_tsa/config.py", f'VERSION = "{VERSION}"'), ("python/pyproject.toml", f'version = "{VERSION}"')],
            "nodejs": [("nodejs/src/config.js", f'VERSION = "{VERSION}"'), ("nodejs/package.json", f'"version": "{VERSION}"')],
            "go": [("go/tsa/config.go", f'"{VERSION}"')],
            "rust": [("rust/src/config.rs", f'VERSION: &str = "{VERSION}"'), ("rust/Cargo.toml", f'version = "{VERSION}"')],
            "csharp": [("csharp/src/Config.cs", f'Version = "{VERSION}"'), ("csharp/FidelirTsa.csproj", f"<Version>{VERSION}</Version>")],
            "java": [("java/src/main/java/com/fidelir/tsa/Config.java", f'VERSION = "{VERSION}"'), ("java/pom.xml", f"<version>{VERSION}</version>")],
            "php": [("php/src/Config.php", f"VERSION = '{VERSION}'"), ("php/composer.json", f'"version": "{VERSION}"')],
            "powershell": [("powershell/FidelirTsa.psd1", f"ModuleVersion     = '{VERSION}'")],
            "bash": [("tools/cli-bash/lib/config.sh", f'FIDELIR_TSA_VERSION="{VERSION}"')],
        }
        missing_versions = [f"{vfile}: {vneedle!r}" for vfile, vneedle in version_checks[lang]
                            if not (TSA_ROOT / vfile).exists() or vneedle not in (TSA_ROOT / vfile).read_text(encoding="utf-8")]
        self.check(not missing_versions, f"{lang}/unity/version-{VERSION}", "expected " + "; ".join(missing_versions))

        # User-Agent uses the short major.minor form (fidelir-tsa-<lang>/1.0); it must track VERSION.
        ua_version = VERSION.rsplit(".", 1)[0]
        ua_file, ua_needle = {
            "python": ("python/src/fidelir_tsa/config.py", f'USER_AGENT = "fidelir-tsa-python/{ua_version}"'),
            "nodejs": ("nodejs/src/config.js", f'USER_AGENT = "fidelir-tsa-nodejs/{ua_version}"'),
            "go": ("go/tsa/config.go", f'"fidelir-tsa-go/{ua_version}"'),
            "rust": ("rust/src/config.rs", f'USER_AGENT: &str = "fidelir-tsa-rust/{ua_version}"'),
            "csharp": ("csharp/src/Config.cs", f'UserAgent = "fidelir-tsa-csharp/{ua_version}"'),
            "java": ("java/src/main/java/com/fidelir/tsa/Config.java", f'USER_AGENT = "fidelir-tsa-java/{ua_version}"'),
            "php": ("php/src/Config.php", f"USER_AGENT = 'fidelir-tsa-php/{ua_version}'"),
            "powershell": ("powershell/src/Config.ps1", f"UserAgent = 'fidelir-tsa-powershell/{ua_version}'"),
            "bash": ("tools/cli-bash/lib/config.sh", f'USER_AGENT="fidelir-tsa-bash/{ua_version}"'),
        }[lang]
        ua_ok = (TSA_ROOT / ua_file).exists() and ua_needle in (TSA_ROOT / ua_file).read_text(encoding="utf-8")
        self.check(ua_ok, f"{lang}/unity/user-agent-{ua_version}", f"expected {ua_needle!r} in {ua_file}")

        layout = {
            "python": ["python/src/fidelir_tsa/" + f for f in ("config.py", "models.py", "transport.py", "client.py", "verifier.py", "__init__.py")],
            "nodejs": ["nodejs/src/" + f for f in ("config.js", "models.js", "transport.js", "client.js", "verifier.js")] + ["nodejs/index.js"],
            "go": ["go/tsa/" + f for f in ("config.go", "models.go", "transport.go", "client.go", "verifier.go", "tsa.go")],
            "rust": ["rust/src/" + f for f in ("config.rs", "models.rs", "transport.rs", "client.rs", "verifier.rs", "lib.rs")],
            "csharp": ["csharp/src/" + f for f in ("Config.cs", "Models.cs", "Transport.cs", "Client.cs", "Verifier.cs", "FidelirTsa.cs")],
            "java": ["java/src/main/java/com/fidelir/tsa/" + f for f in
                     ("Config.java", "Models.java", "Transport.java", "Client.java", "Verifier.java", "FidelirTsa.java")],
            "php": ["php/src/" + f for f in ("Config.php", "Models/StampResult.php", "Models/VerifyResult.php", "Transport.php",
                                              "Client.php", "Verifier.php", "FidelirTsa.php")],
            "powershell": ["powershell/src/" + f for f in ("Config.ps1", "Models.ps1", "Transport.ps1", "Client.ps1", "Verifier.ps1")]
                          + ["powershell/FidelirTsa.psm1", "powershell/FidelirTsa.psd1"],
            "bash": ["tools/cli-bash/fidelir-tsa"] + ["tools/cli-bash/lib/" + f for f in ("config.sh", "models.sh", "der.sh", "transport.sh", "client.sh", "verifier.sh")],
        }[lang]
        missing = [p for p in layout if not (TSA_ROOT / p).exists()]
        self.check(not missing, f"{lang}/unity/layout", f"missing files: {missing}")

        if lang == "bash":
            return

        leaks = {
            "python": ["python/cli.py"], "nodejs": ["nodejs/cli.js", "nodejs/cli.mjs"], "go": ["go/main.go"],
            "rust": ["rust/src/main.rs"], "csharp": ["csharp/src/Program.cs", "csharp/Program.cs"],
            "java": ["java/src/main/java/com/fidelir/tsa/Main.java"], "php": ["php/cli.php"], "powershell": ["powershell/cli.ps1"],
        }[lang]
        leaked = [p for p in leaks if (TSA_ROOT / p).exists()]
        if lang == "nodejs" and '"bin"' in (TSA_ROOT / "nodejs/package.json").read_text(encoding="utf-8"):
            leaked.append("nodejs/package.json:bin")
        if lang == "csharp" and "<OutputType>Exe</OutputType>" in (TSA_ROOT / "csharp/FidelirTsa.csproj").read_text(encoding="utf-8"):
            leaked.append("csharp/FidelirTsa.csproj:OutputType=Exe")
        if lang == "java" and "mainClass" in (TSA_ROOT / "java/pom.xml").read_text(encoding="utf-8"):
            leaked.append("java/pom.xml:mainClass")
        self.check(not leaked, f"{lang}/unity/sdk-no-entrypoint", f"SDK still ships CLI entrypoint: {leaked}")

        pattern = re.compile(SDK_FS_PATTERNS[lang])
        hits: list[str] = []
        for rel in SDK_SOURCES[lang]:
            root = TSA_ROOT / rel
            files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
            for f in files:
                for i, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                    stripped = line.strip()
                    if stripped.startswith(("//", "#", "*", "/*", "<#")):
                        continue
                    if pattern.search(line):
                        hits.append(f"{f.relative_to(TSA_ROOT)}:{i}: {stripped[:100]}")
        self.check(not hits, f"{lang}/unity/sdk-no-filesystem", "filesystem/env access in SDK:\n      " + "\n      ".join(hits[:20]))

    # ------------------------------------------------------------------
    # 2. LIVE
    # ------------------------------------------------------------------
    def run_live(self, lang: str) -> dict[str, Path]:
        print(f"\n=== [{lang}] Live Suite ===")
        self.ensure_fixtures()
        cmd = self.prepare_lang(lang)
        tokens: dict[str, Path] = {}

        tok_text = self.work_dir / f"{lang}_text.tst"
        rc, out, err = self.run_cmd(cmd + ["stamp", "--text", f"fidelir-qa-{lang}", "--out", str(tok_text), "--include-token-base64"] + self._tsa())
        obj, jerr = self.parse_json(out)
        self.check(
            rc == 0 and obj is not None and STAMP_REQUIRED_KEYS.issubset(obj.keys()) and "tokenOut" not in obj
            and obj.get("ok") is True and obj.get("exitCode") == 0 and obj.get("policy") == DEFAULT_POLICY
            and obj.get("hashAlgorithm") == "SHA-256" and GEN_TIME_RE.match(obj.get("genTime") or "") is not None
            and isinstance(obj.get("tokenBase64"), str) and tok_text.exists()
            and base64.b64decode(obj["tokenBase64"]) == tok_text.read_bytes() and obj.get("tokenSize") == tok_text.stat().st_size,
            f"{lang}/live/stamp-text-b64", f"rc={rc} jerr={jerr} err={err[:160]} obj={obj}",
        )
        nonce_text = obj.get("nonce") if obj else ""
        if tok_text.exists():
            tokens["text"] = tok_text

        rc, out, _ = self.run_cmd(cmd + ["verify", "--token", str(tok_text), "--text", f"fidelir-qa-{lang}", "--nonce", str(nonce_text)])
        vobj, vjerr = self.parse_json(out)
        self.check(
            rc == 0 and vobj is not None and VERIFY_REQUIRED_KEYS.issubset(vobj.keys()) and vobj.get("valid") is True
            and list(vobj.get("checks", {}).keys()) == CHECK_ORDER
            and all(vobj["checks"][k].get("passed") is True for k in ALL_7_CHECKS)
            and (vobj.get("revocation") or {}).get("method") == "ocsp" and vobj["revocation"].get("status") == "good"
            and vobj.get("warnings") == [],
            f"{lang}/live/verify-ocsp", f"rc={rc} jerr={vjerr} obj={vobj}",
        )

        rc, out, _ = self.run_cmd(cmd + ["verify", "--token", str(tok_text), "--text", f"fidelir-qa-{lang}",
                                         "--ca", str(self.ca_path), "--offline-crl", str(self.crl_path), "--offline"])
        vobj, vjerr = self.parse_json(out)
        self.check(
            rc == 0 and vobj is not None and vobj.get("valid") is True
            and (vobj.get("revocation") or {}).get("method") == "crl" and vobj["revocation"].get("source") == "offline-memory",
            f"{lang}/live/verify-offline", f"rc={rc} jerr={vjerr} obj={vobj}",
        )

        sample_file = self.work_dir / f"{lang}_sample.bin"
        sample_file.write_bytes(b"Fidelir binary payload \x00\x01\x02\xff " + lang.encode())
        tok_file = self.work_dir / f"{lang}_file512.tst"
        rc, out, _ = self.run_cmd(cmd + ["stamp", "--file", str(sample_file), "--hash", "sha512", "--out", str(tok_file)] + self._tsa())
        sobj, sjerr = self.parse_json(out)
        self.check(
            rc == 0 and sobj is not None and sobj.get("ok") is True and sobj.get("hashAlgorithm") == "SHA-512" and "tokenBase64" not in sobj,
            f"{lang}/live/stamp-file-sha512", f"rc={rc} jerr={sjerr} obj={sobj}",
        )
        rc, out, _ = self.run_cmd(cmd + ["verify", "--token", str(tok_file), "--file", str(sample_file),
                                         "--ca", str(self.ca_path), "--offline-crl", str(self.crl_path)])
        vobj, vjerr = self.parse_json(out)
        self.check(rc == 0 and vobj is not None and vobj.get("valid") is True and vobj.get("hashAlgorithm") == "SHA-512",
                   f"{lang}/live/verify-file-sha512", f"rc={rc} jerr={vjerr} obj={vobj}")

        tok_empty = self.work_dir / f"{lang}_empty.tst"
        rc, out, _ = self.run_cmd(cmd + ["stamp", "--text", "", "--out", str(tok_empty)] + self._tsa())
        sobj, _ = self.parse_json(out)
        rc2, out2, _ = self.run_cmd(cmd + ["verify", "--token", str(tok_empty), "--text", "",
                                           "--ca", str(self.ca_path), "--offline-crl", str(self.crl_path)])
        vobj2, _ = self.parse_json(out2)
        self.check(rc == 0 and sobj is not None and sobj.get("ok") is True and rc2 == 0 and vobj2 is not None and vobj2.get("valid") is True,
                   f"{lang}/live/empty-text", f"stamp_rc={rc} verify_rc={rc2} v={vobj2}")
        return tokens

    # ------------------------------------------------------------------
    # 3. ADVERSARIAL (live token)
    # ------------------------------------------------------------------
    def run_adversarial(self, lang: str, valid_token: Path, valid_text: str) -> None:
        print(f"\n=== [{lang}] Adversarial Suite (live token) ===")
        self.ensure_fixtures()
        cmd = self.prepare_lang(lang)
        offline = ["--ca", str(self.ca_path), "--offline-crl", str(self.crl_path)]
        cases = [
            ("tampered-data", ["--text", valid_text + "-TAMPERED"] + offline, 2, "messageImprint"),
            ("wrong-nonce", ["--text", valid_text, "--nonce", "deadbeefcafebabe"] + offline, 2, "policyAndNonce"),
            ("wrong-policy", ["--text", valid_text, "--policy", "1.2.3.4.5"] + offline, 2, "policyAndNonce"),
            ("untrusted-ca", ["--text", valid_text, "--ca", str(self.fake_ca_path), "--offline-crl", str(self.crl_path)], 2, "certChain"),
        ]
        for label, extra, want_rc, want_step in cases:
            rc, out, _ = self.run_cmd(cmd + ["verify", "--token", str(valid_token)] + extra)
            obj, jerr = self.parse_json(out)
            self.check(rc == want_rc and obj is not None and obj.get("valid") is False
                       and (obj.get("error") or {}).get("step") == want_step,
                       f"{lang}/adv/{label}", f"rc={rc} jerr={jerr} err={obj.get('error') if obj else None}")

        rc, out, _ = self.run_cmd(cmd + ["verify", "--token", str(valid_token), "--text", valid_text, "--ca", str(self.ca_path),
                                         "--ocsp-url", "http://127.0.0.1:1/ocsp", "--crl-url", DEFAULT_CRL_URL])
        obj, jerr = self.parse_json(out)
        self.check(rc == 0 and obj is not None and obj.get("valid") is True
                   and (obj.get("revocation") or {}).get("fallbackUsed") is True
                   and any(w.startswith("OCSP transport unavailable") for w in obj.get("warnings", [])),
                   f"{lang}/adv/ocsp-fallback-crl", f"rc={rc} jerr={jerr} obj={obj}")

    # ------------------------------------------------------------------
    # 4. CORPUS (synthetic PKI, expectation + differential parity)
    # ------------------------------------------------------------------
    @staticmethod
    def _norm_warning(w: str) -> str:
        if w.startswith("OCSP transport unavailable"):
            return "OCSP transport unavailable; fell back to CRL " + w.rsplit("fell back to CRL ", 1)[-1]
        if w.startswith("Ignored unusable AIA caIssuers response"):
            return w.split("):", 1)[0] + ")"
        return w

    def _normalize(self, case, obj: dict | None) -> dict | None:
        if obj is None:
            return None
        err = obj.get("error")
        nerr = None
        if isinstance(err, dict):
            nerr = {"category": err.get("category"), "step": err.get("step")}
            if case.compare_message:
                nerr["message"] = err.get("message")
            if err.get("category") == "usage":
                nerr["step"] = "cli|input" if err.get("step") in ("cli", "input") else err.get("step")
        if case.args[0] == "stamp":
            return {
                "ok": obj.get("ok"), "exitCode": obj.get("exitCode"), "status": obj.get("status"), "policy": obj.get("policy"),
                "hashAlgorithm": obj.get("hashAlgorithm"), "imprint": obj.get("imprint"),
                "nonceLen": len(obj["nonce"]) if isinstance(obj.get("nonce"), str) else None,
                "serial": obj.get("serial"), "genTimeOk": GEN_TIME_RE.match(obj.get("genTime") or "") is not None,
                "accuracy": obj.get("accuracy"), "error": nerr,
            }
        checks = obj.get("checks") or {}
        return {
            "valid": obj.get("valid"), "exitCode": obj.get("exitCode"), "serial": obj.get("serial"), "genTime": obj.get("genTime"),
            "policy": obj.get("policy"), "hashAlgorithm": obj.get("hashAlgorithm"), "imprint": obj.get("imprint"),
            "nonce": obj.get("nonce"), "chainLength": obj.get("chainLength"), "rootSubject": obj.get("rootSubject"),
            "revocation": obj.get("revocation"),
            "checks": [[k, v.get("passed"), v.get("detail") if v.get("passed") else None] for k, v in checks.items()],
            "warnings": [self._norm_warning(w) for w in obj.get("warnings") or []],
            "error": nerr,
        }

    def _run_case(self, lang: str, case) -> tuple[dict | None, str, int, dict[str, int], bool]:
        cmd = self.prepare_lang(lang)
        out_path = self.work_dir / "corpus-out" / f"{case.id}-{lang}.tst"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.unlink(missing_ok=True)
        args = [str(out_path) if a == "{OUT}" else a for a in case.args]
        before = {p: self.corpus.hit_count(p) for p in case.hits}
        rc, out, err = self.run_cmd(cmd + args, timeout=120)
        delta = {p: self.corpus.hit_count(p) - before[p] for p in case.hits}
        obj, jerr = self.parse_json(out)
        return obj, jerr or err[:200], rc, delta, out_path.exists()

    def _expect(self, case, obj: dict | None, jerr: str, rc: int, delta: dict[str, int], wrote: bool) -> list[str]:
        problems: list[str] = []
        if obj is None:
            return [f"no JSON ({jerr})"]
        want_rc = case.rc if isinstance(case.rc, tuple) else (case.rc,)
        if rc not in want_rc or obj.get("exitCode") != rc:
            problems.append(f"rc={rc} exitCode={obj.get('exitCode')} expected {case.rc}")
        is_stamp = case.args[0] == "stamp"
        required = STAMP_REQUIRED_KEYS if is_stamp else VERIFY_REQUIRED_KEYS
        if not required.issubset(obj.keys()):
            problems.append(f"missing keys {sorted(required - set(obj.keys()))}")
        success = obj.get("ok" if is_stamp else "valid")
        err = obj.get("error")
        if case.rc == 0:
            if success is not True or err is not None:
                problems.append(f"expected success, error={err}")
            if not is_stamp and list((obj.get("checks") or {}).keys()) != CHECK_ORDER:
                problems.append(f"checks order {list((obj.get('checks') or {}).keys())}")
        else:
            if success is not False or not isinstance(err, dict):
                problems.append(f"expected failure with error object, got success={success} error={err}")
            else:
                if case.category and err.get("category") != case.category:
                    problems.append(f"category={err.get('category')} expected {case.category}")
                steps = case.step if isinstance(case.step, tuple) else (case.step,)
                if case.step and err.get("step") not in steps:
                    problems.append(f"step={err.get('step')} expected {case.step} (message: {err.get('message')})")
                if not is_stamp and err.get("step") in ALL_7_CHECKS:
                    chk = (obj.get("checks") or {}).get(err["step"])
                    if not chk or chk.get("passed") is not False:
                        problems.append(f"failing check {err['step']} not recorded as passed=false")
        if case.out_file and (wrote != (case.rc == 0)):
            problems.append(f"token file written={wrote}")
        for fn in case.checks:
            msg = fn(obj)
            if msg:
                problems.append(msg)
        for path, (op, n) in case.hits.items():
            got = delta.get(path, 0)
            if (op == "eq" and got != n) or (op == "gt" and got <= n):
                problems.append(f"HTTP hits {path}={got} expected {op} {n}")
        return problems

    def run_corpus(self, langs: list[str], include_live: bool) -> None:
        corpus = self.ensure_corpus()
        print(f"\n=== Corpus Suite ({len(corpus.cases)} cases x {len(langs)} languages) ===")
        for lang in langs:
            self.prepare_lang(lang)
        for case in corpus.cases:
            if case.live and not include_live:
                continue
            if case.hits:
                results = {lang: self._run_case(lang, case) for lang in langs}
            else:
                with ThreadPoolExecutor(max_workers=len(langs)) as pool:
                    futs = {lang: pool.submit(self._run_case, lang, case) for lang in langs}
                    results = {lang: f.result() for lang, f in futs.items()}
            for lang in langs:
                obj, jerr, rc, delta, wrote = results[lang]
                problems = self._expect(case, obj, jerr, rc, delta, wrote)
                self.check(not problems, f"{lang}/corpus/{case.id}", "; ".join(problems))
            parity_langs = [lang for lang in langs if lang in SDK_LANGS]
            if len(parity_langs) > 1:
                groups: dict[str, list[str]] = {}
                norms: dict[str, dict | None] = {}
                for lang in parity_langs:
                    norms[lang] = self._normalize(case, results[lang][0])
                    groups.setdefault(json.dumps(norms[lang], sort_keys=True, ensure_ascii=False), []).append(lang)
                if len(groups) == 1:
                    self.ok(f"parity/{case.id}")
                else:
                    ref_lang = max(groups.values(), key=len)[0]
                    ref = norms[ref_lang] or {}
                    lines = []
                    for members in groups.values():
                        if ref_lang in members:
                            continue
                        n = norms[members[0]] or {}
                        diffs = [f"{k}: {n.get(k)!r} vs {ref.get(k)!r}" for k in sorted(set(n) | set(ref)) if n.get(k) != ref.get(k)]
                        lines.append(f"{','.join(members)} differ from {ref_lang}: " + " | ".join(diffs)[:600])
                    self.fail(f"parity/{case.id}", "\n      ".join(lines))

    # ------------------------------------------------------------------
    # 5. SDK (in-memory library API)
    # ------------------------------------------------------------------
    def run_sdk(self, lang: str) -> None:
        print(f"\n=== [{lang}] In-Memory SDK Suite ===")
        self.ensure_fixtures()
        if lang == "bash":
            self.ok("bash/sdk/n-a (CLI tool, not an SDK)")
            return
        ca, crl = str(self.ca_path), str(self.crl_path)

        if lang == "python":
            code = (
                f"import sys; sys.path.insert(0, {str(TSA_ROOT / 'python' / 'src')!r}); import io; "
                f"ca = open({ca!r}, 'rb').read(); crl = open({crl!r}, 'rb').read(); "
                "import fidelir_tsa; "
                "opened = []; sys.addaudithook(lambda ev, a: opened.append(a[0]) if ev == 'open' and isinstance(a[0], str) and not a[0].endswith(('.py', '.pyc', '.so')) and '/lib' not in a[0] and not a[0].startswith('/etc/') else None); "
                f"assert fidelir_tsa.__version__ == {VERSION!r}; "
                "s = fidelir_tsa.stamp(stream=io.BytesIO(b'sdk-mem-py')); "
                "assert s.ok and s.token_der, s.to_json(); "
                "v = fidelir_tsa.verify(token=s.token_der, data=b'sdk-mem-py', nonce=s.nonce, ca=ca, offline_crl=crl, offline=True); "
                "assert v.valid and v.revocation.source == 'offline-memory', v.to_json(); "
                "import hashlib; d = fidelir_tsa.verify(token=s.token_der, digest=hashlib.sha256(b'sdk-mem-py').digest(), ca=ca, offline_crl=crl, offline=True); "
                "assert d.valid, d.to_json(); "
                "assert not opened, opened; print('SDK_OK')"
            )
            rc, out, err = self.run_cmd([self.python_bin, "-c", code])
            self.check(rc == 0 and "SDK_OK" in out, "python/sdk/in-memory-zero-fs", f"rc={rc} out={out} err={err}")

        elif lang == "nodejs":
            code = (
                f"import fs from 'node:fs'; import {{ Readable }} from 'node:stream'; import crypto from 'node:crypto';"
                f"const tsa = await import({str(TSA_ROOT / 'nodejs' / 'index.js')!r});"
                f"const ca = fs.readFileSync({ca!r}); const crl = fs.readFileSync({crl!r});"
                "const s = await tsa.stamp({ stream: Readable.from([Buffer.from('sdk-mem-node')]) });"
                "if (!s.ok || !s.tokenDer) throw new Error(JSON.stringify(s));"
                "const v = await tsa.verify({ token: s.tokenDer, data: Buffer.from('sdk-mem-node'), nonce: s.nonce, ca, offlineCrl: crl, offline: true });"
                "if (!v.valid || v.revocation.source !== 'offline-memory') throw new Error(JSON.stringify(v));"
                "const d = await tsa.verify({ token: s.tokenDer, digest: crypto.createHash('sha256').update('sdk-mem-node').digest(), ca, offlineCrl: crl, offline: true });"
                "if (!d.valid) throw new Error(JSON.stringify(d));"
                "console.log('SDK_OK');"
            )
            rc, out, err = self.run_cmd(["node", "--input-type=module", "-e", code])
            self.check(rc == 0 and "SDK_OK" in out, "nodejs/sdk/in-memory", f"rc={rc} out={out} err={err}")

        elif lang == "php":
            code = (
                f"require_once {str(TSA_ROOT / 'php' / 'src' / 'FidelirTsa.php')!r};"
                "use Fidelir\\Tsa\\FidelirTsa;"
                f"if (FidelirTsa::VERSION !== '{VERSION}') exit(2);"
                "$st = fopen('php://memory', 'r+'); fwrite($st, 'sdk-mem-php'); rewind($st);"
                "$s = FidelirTsa::stamp(['stream' => $st]);"
                "if (!$s->ok || $s->tokenDer === null) { echo $s->toJson(); exit(3); }"
                f"$ca = file_get_contents({ca!r}); $crl = file_get_contents({crl!r});"
                "$v = FidelirTsa::verify(['token' => $s->tokenDer, 'data' => 'sdk-mem-php', 'nonce' => $s->nonce, 'ca' => $ca, 'offlineCrl' => $crl, 'offline' => true]);"
                "if (!$v->valid || $v->revocation['source'] !== 'offline-memory') { echo $v->toJson(); exit(4); }"
                "$d = FidelirTsa::verify(['token' => $s->tokenDer, 'digest' => hash('sha256', 'sdk-mem-php', true), 'ca' => $ca, 'offlineCrl' => $crl, 'offline' => true]);"
                "if (!$d->valid) { echo $d->toJson(); exit(5); }"
                "echo 'SDK_OK';"
            )
            rc, out, err = self.run_cmd(["php", "-r", code])
            self.check(rc == 0 and "SDK_OK" in out, "php/sdk/in-memory", f"rc={rc} out={out} err={err}")

        elif lang == "powershell":
            ps = (
                f"Import-Module {str(TSA_ROOT / 'powershell' / 'FidelirTsa.psd1')!r} -Force; "
                "$data = [System.Text.Encoding]::UTF8.GetBytes('sdk-mem-ps'); "
                "$ms = [System.IO.MemoryStream]::new($data); "
                "$s = Invoke-FidelirStamp -Stream $ms; "
                "if (-not $s.ok -or $null -eq $s.tokenDer) { Write-Output (ConvertTo-FidelirJson $s); exit 2 }; "
                f"$ca = [System.IO.File]::ReadAllBytes({ca!r}); $crl = [System.IO.File]::ReadAllBytes({crl!r}); "
                "$v = Test-FidelirTimestamp -Token $s.tokenDer -Data $data -Nonce $s.nonce -Ca $ca -OfflineCrl $crl -Offline; "
                "if (-not $v.valid -or $v.revocation.source -ne 'offline-memory') { Write-Output (ConvertTo-FidelirJson $v); exit 3 }; "
                "$dg = [System.Security.Cryptography.SHA256]::HashData($data); "
                "$d = Test-FidelirTimestamp -Token $s.tokenDer -Digest $dg -Ca $ca -OfflineCrl $crl -Offline; "
                "if (-not $d.valid) { Write-Output (ConvertTo-FidelirJson $d); exit 4 }; "
                "$exported = (Get-Module FidelirTsa).ExportedFunctions.Keys | Sort-Object; "
                "if (($exported -join ',') -ne 'ConvertTo-FidelirJson,Invoke-FidelirStamp,Test-FidelirTimestamp') { Write-Output \"exports: $exported\"; exit 5 }; "
                "Write-Output 'SDK_OK'"
            )
            rc, out, err = self.run_cmd(["pwsh", "-NoProfile", "-Command", ps])
            self.check(rc == 0 and "SDK_OK" in out, "powershell/sdk/in-memory", f"rc={rc} out={out} err={err}")

        elif lang == "go":
            rc, out, err = self.run_cmd(["go", "vet", "./..."], cwd=TSA_ROOT / "go", timeout=180)
            self.check(rc == 0, "go/sdk/go-vet", f"rc={rc} out={out} err={err}")
            rc, out, err = self.run_cmd(["go", "test", "-race", "./..."], cwd=TSA_ROOT / "go", timeout=300)
            self.check(rc == 0 and "no test files" not in out, "go/sdk/go-test", f"rc={rc} out={out} err={err}")

        elif lang == "rust":
            rc, out, err = self.run_cmd(["cargo", "test", "--quiet"], cwd=TSA_ROOT / "rust", timeout=600)
            self.check(rc == 0, "rust/sdk/cargo-test", f"rc={rc} out={out[-800:]} err={err[-800:]}")

        elif lang == "csharp":
            rc, out, err = self.run_cmd(["dotnet", "build", "-c", "Release", "-warnaserror"], cwd=TSA_ROOT / "csharp", timeout=240)
            self.check(rc == 0, "csharp/sdk/dotnet-build", f"rc={rc} out={out[-800:]} err={err}")

        elif lang == "java":
            rc, out, err = self.run_cmd(["mvn", "-q", "test"], cwd=TSA_ROOT / "java", timeout=300)
            self.check(rc == 0, "java/sdk/mvn-test", f"rc={rc} out={out[-800:]} err={err[-400:]}")

    # ------------------------------------------------------------------
    # 6. INTEROP
    # ------------------------------------------------------------------
    def run_interop(self, langs: list[str], tokens: dict[str, tuple[Path, str]]) -> None:
        print(f"\n=== Cross-Language Interop Matrix ({len(langs)}x{len(tokens)}) ===")
        self.ensure_fixtures()
        for verifier in langs:
            cmd = self.prepare_lang(verifier)
            for stamper, (tok_path, payload_text) in tokens.items():
                rc, out, _ = self.run_cmd(cmd + ["verify", "--token", str(tok_path), "--text", payload_text,
                                                 "--ca", str(self.ca_path), "--offline-crl", str(self.crl_path), "--offline"])
                obj, jerr = self.parse_json(out)
                self.check(rc == 0 and obj is not None and obj.get("valid") is True, f"interop/{stamper}->{verifier}",
                           f"rc={rc} jerr={jerr} err={obj.get('error') if obj else None}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Fidelir Public TSA QA & CI Test Suite")
    parser.add_argument("--lang", default="all", help="Comma-separated languages or 'all' (" + ",".join(ALL_LANGS) + ")")
    parser.add_argument("--suite", default="all", help="Comma-separated suites or 'all' (" + ",".join(ALL_SUITES) + ")")
    parser.add_argument("--case", default="", help="Only run corpus cases whose id starts with one of these comma-separated prefixes")
    parser.add_argument("--no-live-corpus", action="store_true", help="Skip corpus cases that need trust.fidelir.com")
    parser.add_argument("--python-bin", default=sys.executable, help="Python interpreter for the python SDK")
    parser.add_argument("--tsa-url", default="", help="Stamp against this RFC 3161 URL instead of the SDK default")
    args = parser.parse_args()

    langs = ALL_LANGS if args.lang == "all" else [x.strip() for x in args.lang.split(",") if x.strip()]
    suites = ALL_SUITES if args.suite == "all" else [x.strip() for x in args.suite.split(",") if x.strip()]
    for l in langs:
        if l not in ALL_LANGS:
            print(f"Unknown language: {l}", file=sys.stderr)
            return 2
    for s in suites:
        if s not in ALL_SUITES:
            print(f"Unknown suite: {s}", file=sys.stderr)
            return 2

    runner = TestRunner(python_bin=args.python_bin, tsa_url=args.tsa_url)
    interop_tokens: dict[str, tuple[Path, str]] = {}
    try:
        for lang in langs:
            if "unity" in suites:
                runner.run_unity(lang)
            live_tokens: dict[str, Path] = {}
            if "live" in suites:
                live_tokens = runner.run_live(lang)
            elif "adversarial" in suites or "interop" in suites:
                runner.ensure_fixtures()
                cmd = runner.prepare_lang(lang)
                tok = runner.work_dir / f"{lang}_seed.tst"
                rc, _, err = runner.run_cmd(cmd + ["stamp", "--text", f"fidelir-qa-{lang}", "--out", str(tok)] + runner._tsa())
                if rc == 0 and tok.exists():
                    live_tokens["text"] = tok
                else:
                    runner.fail(f"{lang}/seed-stamp", f"rc={rc} err={err}")
            if "text" in live_tokens:
                interop_tokens[lang] = (live_tokens["text"], f"fidelir-qa-{lang}")
                if "adversarial" in suites:
                    runner.run_adversarial(lang, live_tokens["text"], f"fidelir-qa-{lang}")
            if "sdk" in suites:
                runner.run_sdk(lang)
        if "corpus" in suites:
            corpus = runner.ensure_corpus()
            if args.case:
                prefixes = tuple(p.strip() for p in args.case.split(",") if p.strip())
                corpus.cases = [c for c in corpus.cases if c.id.startswith(prefixes)]
            runner.run_corpus(langs, include_live=not args.no_live_corpus)
        if "interop" in suites and len(interop_tokens) >= 2:
            runner.run_interop(langs, interop_tokens)
    finally:
        runner.cleanup()

    total = runner.passed + runner.failed
    print("\n============================================================")
    print(f"SUMMARY: {runner.passed}/{total} passed, {runner.failed} failed")
    if runner.failures:
        print("FAILURES:")
        for f in runner.failures:
            print(f"  - {f}")
    print("============================================================")
    return 0 if runner.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
