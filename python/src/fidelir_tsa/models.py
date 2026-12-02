"""Structured result models with canonical cross-language JSON serialization."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ErrorInfo:
    category: str  # "usage" | "io" | "transport" | "verification"
    step: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "step": self.step,
            "message": self.message,
        }


@dataclass
class CheckResult:
    passed: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"passed": self.passed, "detail": self.detail}


@dataclass
class RevocationInfo:
    method: str  # "ocsp" | "crl"
    status: str  # "good" | "revoked" | "unknown"
    source: str
    this_update: str | None = None
    next_update: str | None = None
    fallback_used: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "status": self.status,
            "source": self.source,
            "thisUpdate": self.this_update,
            "nextUpdate": self.next_update,
            "fallbackUsed": self.fallback_used,
        }


@dataclass
class StampResult:
    ok: bool
    exit_code: int
    status: str | None = None
    policy: str | None = None
    hash_algorithm: str | None = None
    imprint: str | None = None
    nonce: str | None = None
    serial: str | None = None
    gen_time: str | None = None
    accuracy: str | None = None
    token_size: int = 0
    token_der: bytes | None = field(default=None, repr=False)
    error: ErrorInfo | None = None

    def to_dict(self, include_token_base64: bool = False) -> dict[str, Any]:
        data: dict[str, Any] = {
            "ok": self.ok,
            "exitCode": self.exit_code,
            "status": self.status,
            "policy": self.policy,
            "hashAlgorithm": self.hash_algorithm,
            "imprint": self.imprint,
            "nonce": self.nonce,
            "serial": self.serial,
            "genTime": self.gen_time,
            "accuracy": self.accuracy,
            "tokenSize": self.token_size,
            "error": self.error.to_dict() if self.error else None,
        }
        if include_token_base64 and self.token_der is not None:
            data["tokenBase64"] = base64.b64encode(self.token_der).decode("ascii")
        return data

    def to_json(self, include_token_base64: bool = False, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(include_token_base64=include_token_base64), indent=indent)


@dataclass
class VerifyResult:
    valid: bool
    exit_code: int
    serial: str | None = None
    gen_time: str | None = None
    policy: str | None = None
    hash_algorithm: str | None = None
    imprint: str | None = None
    nonce: str | None = None
    chain_length: int | None = None
    root_subject: str | None = None
    revocation: RevocationInfo | None = None
    checks: dict[str, CheckResult] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    error: ErrorInfo | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "exitCode": self.exit_code,
            "serial": self.serial,
            "genTime": self.gen_time,
            "policy": self.policy,
            "hashAlgorithm": self.hash_algorithm,
            "imprint": self.imprint,
            "nonce": self.nonce,
            "chainLength": self.chain_length,
            "rootSubject": self.root_subject,
            "revocation": self.revocation.to_dict() if self.revocation else None,
            "checks": {k: v.to_dict() for k, v in self.checks.items()},
            "warnings": list(self.warnings),
            "error": self.error.to_dict() if self.error else None,
        }

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)
