"""
Fidelir Public TSA — Embeddable RFC 3161 SDK (Python). Stateless and in-memory: no filesystem access.

Usage:
    from fidelir_tsa import stamp, verify

    sr = stamp(data=b"hello world")
    vr = verify(token=sr.token_der, data=b"hello world", nonce=sr.nonce)
    print(vr.to_json())
"""

from .client import stamp
from .config import (
    DEFAULT_CA_URL,
    DEFAULT_CRL_URL,
    DEFAULT_OCSP_URL,
    DEFAULT_POLICY_OID,
    DEFAULT_ROOT_SPKI_PIN,
    DEFAULT_TSA_URL,
    VERSION as __version__,
)
from .models import CheckResult, ErrorInfo, RevocationInfo, StampResult, VerifyResult
from .transport import HttpRequest, Transport, TransportError, default_transport
from .verifier import verify

__all__ = [
    "__version__",
    "DEFAULT_CA_URL",
    "DEFAULT_CRL_URL",
    "DEFAULT_OCSP_URL",
    "DEFAULT_POLICY_OID",
    "DEFAULT_ROOT_SPKI_PIN",
    "DEFAULT_TSA_URL",
    "CheckResult",
    "ErrorInfo",
    "HttpRequest",
    "RevocationInfo",
    "StampResult",
    "Transport",
    "TransportError",
    "VerifyResult",
    "default_transport",
    "stamp",
    "verify",
]
