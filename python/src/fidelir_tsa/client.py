"""Embeddable RFC 3161 Timestamping client (stateless, in-memory, no console output)."""

from __future__ import annotations

import hmac
import math
import secrets
from typing import BinaryIO

from asn1crypto import algos, tsp

from .config import DEFAULT_POLICY_OID, DEFAULT_TIMEOUT, DEFAULT_TSA_URL, MAX_HTTP_BYTES, MAX_TIMEOUT
from .models import ErrorInfo, StampResult
from .transport import Transport, TransportError, fetch, is_http_url
from .verifier import (
    TimeStampResp,
    _VerificationError,
    _hash_input,
    _input_count,
    _iso_millis,
    assert_strict_der,
    find_signer,
    parse_token,
    verify_cms_signature,
)

HASH_MAP = {
    "sha256": ("SHA-256", "2.16.840.1.101.3.4.2.1", 32),
    "sha384": ("SHA-384", "2.16.840.1.101.3.4.2.2", 48),
    "sha512": ("SHA-512", "2.16.840.1.101.3.4.2.3", 64),
}

STATUS_LABELS = {
    "granted": "granted",
    "granted_with_mods": "grantedWithMods",
    "rejection": "rejection",
    "waiting": "waiting",
    "revocation_warning": "revocationWarning",
    "revocation_notification": "revocationNotification",
}

FAIL_INFO_ORDER = [
    ("bad_alg", "badAlg"),
    ("bad_request", "badRequest"),
    ("bad_data_format", "badDataFormat"),
    ("time_not_available", "timeNotAvailable"),
    ("unaccepted_policy", "unacceptedPolicy"),
    ("unaccepted_extension", "unacceptedExtension"),
    ("add_info_not_available", "addInfoNotAvailable"),
    ("system_failure", "systemFailure"),
]


def _build_timestamp_request(digest: bytes, hash_oid: str, policy_oid: str, nonce: int) -> bytes:
    req = tsp.TimeStampReq(
        {
            "version": "v1",
            "message_imprint": tsp.MessageImprint(
                {
                    "hash_algorithm": algos.DigestAlgorithm({"algorithm": hash_oid, "parameters": None}),
                    "hashed_message": digest,
                }
            ),
            "req_policy": policy_oid,
            "nonce": nonce,
            "cert_req": True,
        }
    )
    return req.dump()


def _format_accuracy(acc) -> str:
    if acc is None or acc.native is None:
        return "unspecified"
    parts = []
    for key, unit in (("seconds", "s"), ("millis", "ms"), ("micros", "us")):
        v = acc[key].native
        if v is not None and v > 0:
            parts.append(f"{v}{unit}")
    return " ".join(parts) if parts else "unspecified"


def _rejection_message(status_name: str, status_info) -> str:
    fail_native = status_info["fail_info"].native or set()
    fail = ",".join(camel for snake, camel in FAIL_INFO_ORDER if snake in fail_native) or "none"
    strings = status_info["status_string"].native or []
    text = "; ".join(strings) if strings else "none"
    return f"TSA rejected request: status={status_name}, failInfo={fail}, statusString={text}"


def stamp(
    *,
    data: bytes | None = None,
    stream: BinaryIO | None = None,
    digest: bytes | None = None,
    hash_alg: str = "sha256",
    tsa_url: str = DEFAULT_TSA_URL,
    policy_oid: str = DEFAULT_POLICY_OID,
    timeout: float = DEFAULT_TIMEOUT,
    transport: Transport | None = None,
) -> StampResult:
    """
    Request an RFC 3161 TimeStampToken and return a structured StampResult with the token in `token_der`.
    Never touches the filesystem, never prints, and never raises for usage/transport/verification failures.
    """

    def fail(exit_code: int, category: str, step: str, message: str, status: str | None = None) -> StampResult:
        return StampResult(ok=False, exit_code=exit_code, status=status, error=ErrorInfo(category, step, message))

    if _input_count(data, stream, digest) != 1:
        return fail(1, "usage", "input", "Specify exactly one of data, stream, or digest")
    alg_key = (hash_alg or "").lower()
    if alg_key not in HASH_MAP:
        return fail(1, "usage", "input", f"Unsupported hash algorithm: {hash_alg} (use sha256, sha384, or sha512)")
    hash_label, hash_oid, hash_len = HASH_MAP[alg_key]
    if digest is not None and len(digest) != hash_len:
        return fail(1, "usage", "input", f"Digest length {len(digest)} does not match {hash_label} ({hash_len} bytes)")
    if not is_http_url(tsa_url):
        return fail(1, "usage", "input", "Invalid tsaUrl: unsupported URL scheme")
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        return fail(1, "usage", "input", "timeout must be positive and at most 600s")
    if not math.isfinite(timeout) or not 0 < timeout <= MAX_TIMEOUT:
        return fail(1, "usage", "input", "timeout must be positive and at most 600s")

    try:
        message_digest = _hash_input(alg_key, data, stream, digest)
    except Exception as exc:
        return fail(1, "io", "input", f"Cannot read input stream: {exc}")

    nonce = secrets.randbits(63) | (1 << 62)
    nonce_hex = f"{nonce:016x}"
    try:
        req_der = _build_timestamp_request(message_digest, hash_oid, policy_oid, nonce)
    except (ValueError, TypeError) as exc:
        return fail(1, "usage", "input", f"Invalid request parameters (policy OID '{policy_oid}'?): {exc}")

    try:
        resp_der = fetch(transport, "POST", tsa_url, MAX_HTTP_BYTES, timeout, req_der, "application/timestamp-query")
    except TransportError as exc:
        return fail(1, "transport", "http", f"TSA HTTP request failed: {exc}")

    status_name: str | None = None
    try:
        assert_strict_der(resp_der)
        status_info = TimeStampResp.load(resp_der)["status"]
        raw_status = status_info["status"].native
        status_name = STATUS_LABELS.get(raw_status, str(raw_status))
        if raw_status not in ("granted", "granted_with_mods"):
            return fail(2, "verification", "response", _rejection_message(status_name, status_info), status_name)

        pt = parse_token(resp_der)
        signer = find_signer(pt)
        verify_cms_signature(pt, signer)

        tst = pt.tst_info
        resp_nonce = tst["nonce"].native
        if resp_nonce is None or resp_nonce != nonce:
            got = format(resp_nonce, "x") if resp_nonce is not None else "none"
            raise _VerificationError(f"Nonce mismatch: expected={nonce_hex} got={got}")
        resp_policy = tst["policy"].dotted
        if resp_policy != policy_oid:
            raise _VerificationError(f"Policy mismatch: expected={policy_oid} got={resp_policy}")
        imprint = tst["message_imprint"]
        if imprint["hash_algorithm"]["algorithm"].dotted != hash_oid or not hmac.compare_digest(
            imprint["hashed_message"].native, message_digest
        ):
            raise _VerificationError("messageImprint mismatch in TSA response")
    except _VerificationError as exc:
        return fail(2, "verification", "response", f"Invalid TSA response: {exc}", status_name)
    except Exception as exc:
        return fail(2, "verification", "response", f"Malformed TimeStampResp: {exc}", status_name)

    return StampResult(
        ok=True,
        exit_code=0,
        status=status_name,
        policy=resp_policy,
        hash_algorithm=hash_label,
        imprint=message_digest.hex(),
        nonce=nonce_hex,
        serial=format(tst["serial_number"].native, "x"),
        gen_time=_iso_millis(pt.gen_time),
        accuracy=_format_accuracy(tst["accuracy"]),
        token_size=len(pt.token_der),
        token_der=pt.token_der,
        error=None,
    )
