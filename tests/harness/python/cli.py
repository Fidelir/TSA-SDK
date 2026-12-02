#!/usr/bin/env python3
"""JSON-only test harness for the fidelir_tsa SDK (stamp | verify). Performs all file I/O; the SDK itself performs no file I/O."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import NoReturn

# Harness lives in tests/harness/python; SDK lives in python/src (sibling of tests/).
_SRC_DIR = str(Path(__file__).resolve().parents[3] / "python" / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from fidelir_tsa import (  # noqa: E402
    DEFAULT_POLICY_OID,
    DEFAULT_TSA_URL,
    ErrorInfo,
    StampResult,
    VerifyResult,
    stamp,
    verify,
)

MAX_FILE_BYTES = 16 * 1024 * 1024


class _Fail(Exception):
    def __init__(self, category: str, step: str, message: str):
        super().__init__(message)
        self.info = ErrorInfo(category, step, message)


class _JsonArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args, mode: str = "verify", **kwargs):
        super().__init__(*args, **kwargs)
        self._mode = mode

    def error(self, message: str) -> NoReturn:
        raise _Fail("usage", "cli", message)


def _read_file(path: str, label: str) -> bytes:
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise _Fail("io", "input", f"Cannot read {label} file: {exc}") from exc
    if len(data) > MAX_FILE_BYTES:
        raise _Fail("io", "input", f"{label} file exceeds {MAX_FILE_BYTES} bytes")
    return data


def _parse_digest(value: str) -> bytes:
    try:
        if not value:
            raise ValueError("empty")
        return bytes.fromhex(value)
    except ValueError as exc:
        raise _Fail("usage", "cli", f"Invalid --digest hex: {value!r}") from exc


class _Inputs:
    """Opens --file as a caller-owned stream; --text and --digest stay in memory."""

    def __init__(self, args):
        self.args = args
        self.stream = None

    def __enter__(self) -> dict:
        a = self.args
        kw: dict = {}
        if a.text is not None:
            kw["data"] = a.text.encode("utf-8")
        if a.digest is not None:
            kw["digest"] = _parse_digest(a.digest)
        if a.file is not None:
            try:
                self.stream = open(a.file, "rb")
            except OSError as exc:
                raise _Fail("io", "input", f"Cannot read input file: {exc}") from exc
            kw["stream"] = self.stream
        return kw

    def __exit__(self, *exc) -> None:
        if self.stream is not None:
            self.stream.close()


def _add_input_args(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--file", help="File to hash (streamed)")
    ap.add_argument("--text", help="UTF-8 string to hash")
    ap.add_argument("--digest", help="Precomputed digest (hex)")


def _run_stamp(argv: list[str]) -> int:
    include_b64 = "--include-token-base64" in argv
    try:
        ap = _JsonArgumentParser(prog="cli.py stamp", description="Request an RFC 3161 timestamp token (JSON output).", mode="stamp")
        _add_input_args(ap)
        ap.add_argument("--out", default="token.tst", help="Output path for DER TimeStampToken (default: token.tst)")
        ap.add_argument("--tsa-url", default=DEFAULT_TSA_URL, help=f"TSA endpoint (default: {DEFAULT_TSA_URL})")
        ap.add_argument("--policy", default=DEFAULT_POLICY_OID, help=f"TSA Policy OID (default: {DEFAULT_POLICY_OID})")
        ap.add_argument("--hash", default="sha256", help="Digest algorithm: sha256 | sha384 | sha512")
        ap.add_argument("--include-token-base64", action="store_true", help="Include tokenBase64 in JSON output")
        args = ap.parse_args(argv)
        with _Inputs(args) as inputs:
            result = stamp(**inputs, hash_alg=args.hash, tsa_url=args.tsa_url, policy_oid=args.policy)
        if result.ok and result.token_der is not None:
            try:
                out = Path(args.out)
                out.parent.mkdir(parents=True, exist_ok=True)
                tmp = out.with_name(out.name + f".{os.getpid()}.tmp")
                tmp.write_bytes(result.token_der)
                os.replace(tmp, out)
            except OSError as exc:
                raise _Fail("io", "output", f"Cannot write token file: {exc}") from exc
    except _Fail as f:
        result = StampResult(ok=False, exit_code=1, error=f.info)
    print(result.to_json(include_token_base64=include_b64))
    return result.exit_code


def _run_verify(argv: list[str]) -> int:
    try:
        ap = _JsonArgumentParser(prog="cli.py verify", description="Verify an RFC 3161 TimeStampToken locally (JSON output).", mode="verify")
        ap.add_argument("--token", required=True, help="DER TimeStampToken or TimeStampResp file")
        _add_input_args(ap)
        ap.add_argument("--nonce", help="Expected nonce in hex")
        ap.add_argument("--policy", default=DEFAULT_POLICY_OID, help=f"Expected TSA Policy OID (default: {DEFAULT_POLICY_OID})")
        ap.add_argument("--ca", help="Root CA certificate file (DER/PEM)")
        ap.add_argument("--ocsp-url", help="Override OCSP responder URL")
        ap.add_argument("--crl-url", help="Override fallback CRL URL")
        ap.add_argument("--offline-crl", help="Local DER/PEM CRL file (disables AIA fetching and online revocation)")
        ap.add_argument("--offline", action="store_true", help="No network at all (requires --ca and --offline-crl)")
        ap.add_argument("--allow-http", action="store_true", help="Allow plain-HTTP certificate-embedded URLs")
        ap.add_argument("--allow-private-network", action="store_true", help="Allow non-public certificate-embedded URLs")
        args = ap.parse_args(argv)
        token = _read_file(args.token, "token")
        ca = _read_file(args.ca, "CA") if args.ca else None
        crl = _read_file(args.offline_crl, "CRL") if args.offline_crl else None
        with _Inputs(args) as inputs:
            result = verify(
                token=token,
                **inputs,
                nonce=args.nonce,
                policy_oid=args.policy,
                ca=ca,
                ocsp_url=args.ocsp_url,
                crl_url=args.crl_url,
                offline_crl=crl,
                offline=args.offline,
                allow_http=args.allow_http,
                allow_private_network=args.allow_private_network,
            )
    except _Fail as f:
        result = VerifyResult(valid=False, exit_code=1, error=f.info)
    print(result.to_json())
    return result.exit_code


def main() -> int:
    if len(sys.argv) < 2:
        print(VerifyResult(valid=False, exit_code=1, error=ErrorInfo("usage", "cli", "Subcommand required (stamp or verify)")).to_json())
        return 1
    sub = sys.argv[1]
    if sub in ("-h", "--help", "help"):
        print("Usage: python3 cli.py <stamp|verify> [options] (use --help after subcommand)", file=sys.stderr)
        return 0
    if sub == "stamp":
        return _run_stamp(sys.argv[2:])
    if sub == "verify":
        return _run_verify(sys.argv[2:])
    print(VerifyResult(valid=False, exit_code=1, error=ErrorInfo("usage", "cli", f'Unknown subcommand "{sub}" (expected stamp or verify)')).to_json())
    return 1


if __name__ == "__main__":
    sys.exit(main())
