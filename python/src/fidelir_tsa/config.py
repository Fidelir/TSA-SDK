"""Shared SDK constants and defaults for Fidelir Public TSA."""

from __future__ import annotations

import datetime

VERSION = "1.0.0"
DEFAULT_TSA_URL = "https://trust.fidelir.com/tsa"
DEFAULT_POLICY_OID = "0.4.0.2023.1.1"
DEFAULT_CA_URL = "https://trust.fidelir.com/cer/root.cer"
# SHA-256 of SubjectPublicKeyInfo DER of Fidelir Trust Services Root CA
DEFAULT_ROOT_SPKI_PIN = "5ca9772d54a693cb7cbe9f44339b9d133b38cb3897c3ba1217f4438460f10dfd"
DEFAULT_OCSP_URL = "https://trust.fidelir.com/ocsp/root"
DEFAULT_CRL_URL = "https://trust.fidelir.com/crl/root.crl"
DEFAULT_TIMEOUT = 15.0
MAX_TIMEOUT = 600.0
USER_AGENT = "fidelir-tsa-python/1.0"
CLOCK_SKEW = datetime.timedelta(minutes=5)
MAX_HTTP_BYTES = 2 * 1024 * 1024
MAX_CRL_HTTP_BYTES = 10 * 1024 * 1024
MAX_AIA_FETCHES = 4
MAX_CHAIN_INTERMEDIATES = 8
MAX_DER_DEPTH = 32
MIN_RSA_BITS = 2048
MAX_RSA_BITS = 8192
