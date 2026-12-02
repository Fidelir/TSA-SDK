"""Embeddable RFC 3161 local token verifier (stateless, in-memory, no console output)."""

from __future__ import annotations

import datetime
import hashlib
import hmac
import math
import re
from dataclasses import dataclass
from typing import BinaryIO

from asn1crypto import cms, core, crl as a_crl, tsp, x509 as a_x509
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, ExtensionOID

from .config import (
    CLOCK_SKEW,
    DEFAULT_CA_URL,
    DEFAULT_CRL_URL,
    DEFAULT_OCSP_URL,
    DEFAULT_POLICY_OID,
    DEFAULT_ROOT_SPKI_PIN,
    DEFAULT_TIMEOUT,
    MAX_AIA_FETCHES,
    MAX_CHAIN_INTERMEDIATES,
    MAX_CRL_HTTP_BYTES,
    MAX_DER_DEPTH,
    MAX_HTTP_BYTES,
    MAX_RSA_BITS,
    MAX_TIMEOUT,
    MIN_RSA_BITS,
)
from .models import CheckResult, ErrorInfo, RevocationInfo, VerifyResult
from .transport import Transport, TransportError, fetch, is_http_url, url_policy_check

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SIGNING_CERT_V2 = "1.2.840.113549.1.9.16.2.47"
OID_OCSP_NO_CHECK = x509.ObjectIdentifier("1.3.6.1.5.5.7.48.1.5")

ALLOWED_HASH_OIDS: dict[str, tuple[str, hashes.HashAlgorithm]] = {
    "2.16.840.1.101.3.4.2.1": ("sha256", hashes.SHA256()),
    "2.16.840.1.101.3.4.2.2": ("sha384", hashes.SHA384()),
    "2.16.840.1.101.3.4.2.3": ("sha512", hashes.SHA512()),
}
HASH_LABELS = {"sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}

# signatureAlgorithm OID -> (key family, bound hash or "" when the hash comes from digestAlgorithm)
SIG_ALGS: dict[str, tuple[str, str]] = {
    "1.2.840.113549.1.1.1": ("rsa", ""),
    "1.2.840.113549.1.1.11": ("rsa", "sha256"),
    "1.2.840.113549.1.1.12": ("rsa", "sha384"),
    "1.2.840.113549.1.1.13": ("rsa", "sha512"),
    "1.2.840.10045.4.3.2": ("ec", "sha256"),
    "1.2.840.10045.4.3.3": ("ec", "sha384"),
    "1.2.840.10045.4.3.4": ("ec", "sha512"),
}
ALLOWED_CURVES = (ec.SECP256R1, ec.SECP384R1, ec.SECP521R1)
ALLOWED_SIG_HASHES = (hashes.SHA256, hashes.SHA384, hashes.SHA512)
GEN_TIME_RE = re.compile(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d*[1-9]))?Z$")
NONCE_RE = re.compile(r"^(?:0[xX])?[0-9a-fA-F]{1,256}$")
_UNIVERSAL_PRIMITIVE = {1, 2, 3, 4, 5, 6, 9, 10, 12, 13, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30}


class _VerificationError(Exception):
    pass


_TransportError = TransportError


# ----------------------------------------------------------------------------------------------
# Strict DER (docs/sdk-contract.md §6)
# ----------------------------------------------------------------------------------------------

def _der_fail(reason: str, offset: int) -> _VerificationError:
    return _VerificationError(f"Non-DER encoding: {reason} at offset {offset}")


def _der_walk(b: bytes, off: int, end: int, depth: int) -> None:
    while off < end:
        start = off
        tag = b[off]
        off += 1
        if tag & 0x1F == 0x1F:
            first = True
            num = 0
            while True:
                if off >= end:
                    raise _der_fail("truncated", start)
                c = b[off]
                off += 1
                if first and c == 0x80:
                    raise _der_fail("non-minimal tag", start)
                first = False
                num = (num << 7) | (c & 0x7F)
                if not c & 0x80:
                    break
            if num < 31:
                raise _der_fail("non-minimal tag", start)
        if off >= end:
            raise _der_fail("truncated", start)
        length = b[off]
        off += 1
        if length == 0x80:
            raise _der_fail("indefinite length", start)
        if length & 0x80:
            n = length & 0x7F
            if n > 4 or off + n > end:
                raise _der_fail("truncated", start)
            if b[off] == 0:
                raise _der_fail("non-minimal length", start)
            length = int.from_bytes(b[off:off + n], "big")
            off += n
            if length < 0x80:
                raise _der_fail("non-minimal length", start)
        if length > end - off:
            raise _der_fail("truncated", start)
        constructed = tag & 0x20
        universal = tag & 0xC0 == 0
        number = tag & 0x1F
        if universal and constructed and number in _UNIVERSAL_PRIMITIVE:
            raise _der_fail("constructed primitive type", start)
        if universal and not constructed:
            v = b[off:off + length]
            if number == 1 and (length != 1 or v[0] not in (0x00, 0xFF)):
                raise _der_fail("invalid BOOLEAN", start)
            if number in (2, 10):
                if length == 0:
                    raise _der_fail("invalid INTEGER", start)
                if length > 1 and ((v[0] == 0x00 and v[1] < 0x80) or (v[0] == 0xFF and v[1] >= 0x80)):
                    raise _der_fail("non-minimal INTEGER", start)
        if constructed:
            if depth + 1 > MAX_DER_DEPTH:
                raise _der_fail("nesting too deep", start)
            _der_walk(b, off, off + length, depth + 1)
            if tag == 0x31:
                _der_check_set_order(b, off, off + length, start)
        off += length


def _der_element_end(b: bytes, off: int) -> int:
    p = off + 1
    if b[off] & 0x1F == 0x1F:
        while b[p] & 0x80:
            p += 1
        p += 1
    length = b[p]
    p += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(b[p:p + n], "big")
        p += n
    return p + length


def _der_check_set_order(b: bytes, off: int, end: int, start: int) -> None:
    prev: bytes | None = None
    while off < end:
        nxt = _der_element_end(b, off)
        cur = b[off:nxt]
        if prev is not None and prev > cur:
            raise _der_fail("SET OF not sorted", start)
        prev = cur
        off = nxt


def assert_strict_der(b: bytes) -> None:
    if not b:
        raise _der_fail("truncated", 0)
    _der_walk(b, 0, len(b), 0)
    end = _der_element_end(b, 0)
    if end != len(b):
        raise _der_fail("trailing bytes", end)


def _der_content(b: bytes, off: int) -> tuple[int, int, int]:
    """(tag, content offset, element end) of a validated single-byte-tag DER element."""
    p = off + 1
    length = b[p]
    p += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(b[p:p + n], "big")
        p += n
    return b[off], p, p + length


def _der_children(b: bytes, off: int) -> list[tuple[int, int, int]]:
    """(tag, element offset, element end) of every child of the constructed element at `off`."""
    _, p, end = _der_content(b, off)
    out = []
    while p < end:
        nxt = _der_element_end(b, p)
        out.append((b[p], p, nxt))
        p = nxt
    return out


def _explicit_inner(b: bytes) -> bytes:
    _, p, end = _der_content(b, 0)
    return b[p:end]


def _raw_signed_attrs(token_der: bytes) -> bytes | None:
    """Exact signedAttrs bytes (with the [0] tag) of the single SignerInfo, taken from the original encoding."""
    ci = _der_children(token_der, 0)
    sd_off = _der_children(token_der, ci[1][1])[0][1]
    signer_infos = _der_children(token_der, sd_off)[-1]
    si_off = _der_children(token_der, signer_infos[1])[0][1]
    for tag, start, end in _der_children(token_der, si_off)[3:4]:
        if tag == 0xA0:
            return token_der[start:end]
    return None


# ----------------------------------------------------------------------------------------------
# Shared parsing helpers (also used by client.stamp)
# ----------------------------------------------------------------------------------------------

def _input_count(data, stream, digest) -> int:
    return sum(x is not None for x in (data, stream, digest))


def _hash_input(hash_name: str, data: bytes | None, stream: BinaryIO | None, digest: bytes | None) -> bytes:
    if digest is not None:
        return bytes(digest)
    h = hashlib.new(hash_name)
    if data is not None:
        h.update(data)
    else:
        while True:
            chunk = stream.read(65536)  # type: ignore[union-attr]
            if not chunk:
                break
            h.update(chunk)
    return h.digest()


def _load_cert_auto(data: bytes) -> x509.Certificate:
    if b"-----BEGIN CERTIFICATE-----" in data:
        return x509.load_pem_x509_certificate(data)
    return x509.load_der_x509_certificate(data)


def _load_crl_auto(data: bytes) -> x509.CertificateRevocationList:
    if b"-----BEGIN X509 CRL-----" in data:
        return x509.load_pem_x509_crl(data)
    return x509.load_der_x509_crl(data)


def _der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def _names(cert: x509.Certificate) -> tuple[bytes, bytes]:
    """Raw DER (issuer, subject) of a certificate; names are compared byte-exact."""
    tbs = a_x509.Certificate.load(_der(cert))["tbs_certificate"]
    return tbs["issuer"].dump(), tbs["subject"].dump()


def _fmt_int(n: int) -> str:
    return format(n, "x")


def _parse_gen_time(raw: bytes) -> datetime.datetime:
    try:
        s = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise _VerificationError("genTime is not valid ASCII") from exc
    m = GEN_TIME_RE.fullmatch(s)
    if not m:
        raise _VerificationError(f"Non-canonical genTime (must be YYYYMMDDHHMMSS[.f]Z without trailing zeros): {s!r}")
    year, month, day, hour, minute, second = (int(m.group(i)) for i in range(1, 7))
    frac = m.group(7) or ""
    micro = int(frac.ljust(6, "0")[:6]) if frac else 0
    try:
        return datetime.datetime(year, month, day, hour, minute, second, micro, tzinfo=datetime.timezone.utc)
    except ValueError as exc:
        raise _VerificationError(f"Invalid calendar date in genTime {s!r}") from exc


def _iso_millis(t: datetime.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def _iso_seconds(t: datetime.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class TimeStampResp(core.Sequence):
    """RFC 3161 TimeStampResp with timeStampToken OPTIONAL (asn1crypto marks it mandatory)."""
    _fields = [("status", tsp.PKIStatusInfo), ("time_stamp_token", cms.ContentInfo, {"optional": True})]


@dataclass
class ParsedToken:
    token_der: bytes
    signed_data: cms.SignedData
    signer_info: cms.SignerInfo
    signed_attrs_der: bytes | None
    tst_der: bytes
    tst_info: tsp.TSTInfo
    gen_time: datetime.datetime
    certs: list[x509.Certificate]


def parse_token(raw: bytes) -> ParsedToken:
    """Structure step: strict DER, TimeStampResp unwrapping, SignedData/TSTInfo shape, canonical genTime."""
    assert_strict_der(raw)
    if raw[0] != 0x30:
        raise _VerificationError("Token is not a DER SEQUENCE")
    try:
        top = _der_children(raw, 0)
        if top and top[0][0] == 0x30:
            status = TimeStampResp.load(raw)["status"]["status"].native
            if status not in ("granted", "granted_with_mods"):
                raise _VerificationError(f"TimeStampResp status is not granted ({status})")
            if len(top) < 2:
                raise _VerificationError("TimeStampResp contains no timeStampToken")
            token_der = raw[top[1][1]:top[1][2]]
        else:
            token_der = raw
        ci = cms.ContentInfo.load(token_der)
        if ci["content_type"].dotted != OID_SIGNED_DATA:
            raise _VerificationError(f"Token content is not CMS SignedData ({ci['content_type'].dotted})")
        sd = ci["content"]
        encap = sd["encap_content_info"]
        if encap["content_type"].dotted != OID_TST_INFO:
            raise _VerificationError(f"encapContentInfo is not id-ct-TSTInfo ({encap['content_type'].dotted})")
        if encap["content"].native is None:
            raise _VerificationError("encapContentInfo has no eContent")
        tst_der = encap["content"].contents
        assert_strict_der(tst_der)
        tst_info = tsp.TSTInfo.load(tst_der)
        _ = tst_info.native
        if tst_info["version"].native != "v1":
            raise _VerificationError(f"TSTInfo.version must be v1, got {tst_info['version'].native}")
        gen_time = _parse_gen_time(tst_info["gen_time"].contents)
        signer_infos = sd["signer_infos"]
        if len(signer_infos) != 1:
            raise _VerificationError(f"Expected 1 SignerInfo, got {len(signer_infos)}")
        si = signer_infos[0]
        signed_attrs_der = _raw_signed_attrs(token_der)
        if signed_attrs_der is not None:
            assert_strict_der(b"\x31" + signed_attrs_der[1:])
        certs: list[x509.Certificate] = []
        if sd["certificates"].native is not None:
            for choice in sd["certificates"]:
                if choice.name == "certificate":
                    certs.append(x509.load_der_x509_certificate(choice.chosen.dump()))
    except _VerificationError:
        raise
    except Exception as exc:
        raise _VerificationError(f"Malformed TimeStampToken: {exc}") from exc
    return ParsedToken(token_der, sd, si, signed_attrs_der, tst_der, tst_info, gen_time, certs)


def find_signer(pt: ParsedToken) -> x509.Certificate:
    if not pt.certs:
        raise _VerificationError("SignedData contains no embedded certificates")
    sid = pt.signer_info["sid"]
    if sid.name == "issuer_and_serial_number":
        want_issuer = sid.chosen["issuer"].dump()
        want_serial = sid.chosen["serial_number"].native
        for c in pt.certs:
            if c.serial_number == want_serial and _names(c)[0] == want_issuer:
                return c
        raise _VerificationError(f"TSU signer certificate (serial={_fmt_int(want_serial)}) not found in token")
    if sid.name == "subject_key_identifier":
        target = sid.chosen.native
        for c in pt.certs:
            try:
                ski = c.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value.digest
            except x509.ExtensionNotFound:
                continue
            if hmac.compare_digest(ski, target):
                return c
        raise _VerificationError("TSU signer certificate matching SKI not found in token")
    raise _VerificationError(f"Unsupported SignerIdentifier type: {sid.name}")


def _check_key(pub, family: str) -> None:
    if family == "rsa":
        if not isinstance(pub, rsa.RSAPublicKey):
            raise _VerificationError("signatureAlgorithm requires an RSA key but the signer key is not RSA")
        if not MIN_RSA_BITS <= pub.key_size <= MAX_RSA_BITS:
            raise _VerificationError(f"RSA key size {pub.key_size} outside {MIN_RSA_BITS}-{MAX_RSA_BITS}")
    else:
        if not isinstance(pub, ec.EllipticCurvePublicKey):
            raise _VerificationError("signatureAlgorithm requires an EC key but the signer key is not EC")
        if not isinstance(pub.curve, ALLOWED_CURVES):
            raise _VerificationError(f"Unsupported EC curve {pub.curve.name}")


def _verify_key_signature(pub, signature: bytes, data: bytes, hash_alg: hashes.HashAlgorithm) -> None:
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(signature, data, padding.PKCS1v15(), hash_alg)
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(signature, data, ec.ECDSA(hash_alg))
        else:
            raise _VerificationError(f"Unsupported public key type: {type(pub).__name__}")
    except InvalidSignature as exc:
        raise _VerificationError("Cryptographic signature verification failed") from exc


def _verify_ess(value, signer: x509.Certificate, certs: list[x509.Certificate]) -> None:
    try:
        scv2 = tsp.SigningCertificateV2.load(value.dump())
        entries = list(scv2["certs"])
    except Exception as exc:
        raise _VerificationError(f"Malformed SigningCertificateV2: {exc}") from exc
    if not entries:
        raise _VerificationError("SigningCertificateV2 contains no ESSCertIDv2 entries")
    signer_der = _der(signer)
    embedded = [_der(c) for c in certs]
    for i, entry in enumerate(entries):
        alg_oid = entry["hash_algorithm"]["algorithm"].dotted
        if alg_oid not in ALLOWED_HASH_OIDS:
            raise _VerificationError(f"Disallowed ESSCertIDv2 hash algorithm OID: {alg_oid}")
        hash_name = ALLOWED_HASH_OIDS[alg_oid][0]
        cert_hash = entry["cert_hash"].native
        if len(cert_hash) != hashlib.new(hash_name).digest_size:
            raise _VerificationError("ESSCertIDv2 certHash length does not match its hash algorithm")
        if i == 0:
            if not hmac.compare_digest(hashlib.new(hash_name, signer_der).digest(), cert_hash):
                raise _VerificationError("ESSCertIDv2 certificate hash does not match TSU certificate")
            if entry["issuer_serial"].native is not None:
                gns = entry["issuer_serial"]["issuer"]
                issuer_der = _names(signer)[0]
                if (
                    len(gns) != 1
                    or gns[0].name != "directory_name"
                    or _explicit_inner(gns[0].chosen.dump()) != issuer_der
                    or entry["issuer_serial"]["serial_number"].native != signer.serial_number
                ):
                    raise _VerificationError("ESSCertIDv2 issuerSerial does not match TSU certificate")
        elif not any(hmac.compare_digest(hashlib.new(hash_name, d).digest(), cert_hash) for d in embedded):
            raise _VerificationError("ESSCertIDv2 entry does not match any embedded certificate")


def verify_cms_signature(pt: ParsedToken, signer: x509.Certificate) -> None:
    si = pt.signer_info
    dig_oid = si["digest_algorithm"]["algorithm"].dotted
    if dig_oid not in ALLOWED_HASH_OIDS:
        raise _VerificationError(f"Disallowed CMS digest algorithm OID: {dig_oid}")
    hash_name, hash_alg = ALLOWED_HASH_OIDS[dig_oid]
    sig_oid = si["signature_algorithm"]["algorithm"].dotted
    if sig_oid not in SIG_ALGS:
        raise _VerificationError(f"Disallowed CMS signature algorithm OID: {sig_oid}")
    family, bound_hash = SIG_ALGS[sig_oid]
    if bound_hash and bound_hash != hash_name:
        raise _VerificationError(f"CMS digestAlgorithm ({hash_name}) mismatches signatureAlgorithm ({bound_hash})")
    pub = signer.public_key()
    _check_key(pub, family)

    signed_attrs = si["signed_attrs"]
    if pt.signed_attrs_der is None or len(signed_attrs) == 0:
        raise _VerificationError("CMS SignerInfo missing required signedAttrs")
    found: dict[str, list] = {OID_CONTENT_TYPE: [], OID_MESSAGE_DIGEST: [], OID_SIGNING_CERT_V2: []}
    for attr in signed_attrs:
        oid = attr["type"].dotted
        if oid in found:
            found[oid].append(attr["values"])
    for oid, label in ((OID_CONTENT_TYPE, "content-type"), (OID_MESSAGE_DIGEST, "message-digest"),
                       (OID_SIGNING_CERT_V2, "SigningCertificateV2")):
        if len(found[oid]) != 1 or len(found[oid][0]) != 1:
            raise _VerificationError(f"CMS signedAttrs must contain exactly one single-valued {label} attribute")
    if found[OID_CONTENT_TYPE][0][0].dotted != OID_TST_INFO:
        raise _VerificationError("Signed content-type attribute is not id-ct-TSTInfo")
    expected_md = hashlib.new(hash_name, pt.tst_der).digest()
    if not hmac.compare_digest(found[OID_MESSAGE_DIGEST][0][0].native, expected_md):
        raise _VerificationError("CMS message-digest does not match TSTInfo DER")
    _verify_ess(found[OID_SIGNING_CERT_V2][0][0], signer, pt.certs)

    _verify_key_signature(pub, si["signature"].native, b"\x31" + pt.signed_attrs_der[1:], hash_alg)


# ----------------------------------------------------------------------------------------------
# Certificates and chain building (§8)
# ----------------------------------------------------------------------------------------------

def _issued_by(child: x509.Certificate, parent: x509.Certificate) -> bool:
    if _names(child)[0] != _names(parent)[1]:
        return False
    if not isinstance(child.signature_hash_algorithm, ALLOWED_SIG_HASHES):
        return False
    try:
        child.verify_directly_issued_by(parent)
    except Exception:
        return False
    return True


def _valid_at(cert: x509.Certificate, t: datetime.datetime) -> bool:
    return cert.not_valid_before_utc <= t <= cert.not_valid_after_utc


def _check_tsu_profile(tsu: x509.Certificate, gen_time: datetime.datetime) -> None:
    try:
        if tsu.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca:
            raise _VerificationError("TSU certificate has BasicConstraints CA=TRUE")
    except x509.ExtensionNotFound:
        pass
    try:
        ku = tsu.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        if not (ku.digital_signature or ku.content_commitment):
            raise _VerificationError("TSU KeyUsage lacks digitalSignature/contentCommitment")
    except x509.ExtensionNotFound:
        pass
    try:
        eku = tsu.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE)
    except x509.ExtensionNotFound as exc:
        raise _VerificationError("TSU certificate missing ExtendedKeyUsage") from exc
    if not eku.critical:
        raise _VerificationError("TSU ExtendedKeyUsage is not marked critical")
    if list(eku.value) != [ExtendedKeyUsageOID.TIME_STAMPING]:
        raise _VerificationError("TSU ExtendedKeyUsage must contain ONLY id-kp-timeStamping")
    if not _valid_at(tsu, gen_time):
        raise _VerificationError(
            f"genTime {_iso_millis(gen_time)} outside TSU validity "
            f"[{_iso_seconds(tsu.not_valid_before_utc)}, {_iso_seconds(tsu.not_valid_after_utc)}]"
        )


def _uris(cert: x509.Certificate, ext_oid, method=None) -> list[str]:
    try:
        ext = cert.extensions.get_extension_for_oid(ext_oid).value
    except x509.ExtensionNotFound:
        return []
    out: list[str] = []
    if ext_oid == ExtensionOID.AUTHORITY_INFORMATION_ACCESS:
        for ad in ext:
            if ad.access_method == method and isinstance(ad.access_location, x509.UniformResourceIdentifier):
                out.append(ad.access_location.value)
    else:
        for dp in ext:
            for gn in dp.full_name or []:
                if isinstance(gn, x509.UniformResourceIdentifier):
                    out.append(gn.value)
    return out


def _parse_cert_bundle(raw: bytes) -> list[x509.Certificate]:
    if b"-----BEGIN CERTIFICATE-----" in raw:
        return list(x509.load_pem_x509_certificates(raw))
    if raw[:1] == b"\x30":
        try:
            return [x509.load_der_x509_certificate(raw)]
        except ValueError:
            pass
    ci = cms.ContentInfo.load(raw)
    if ci["content_type"].dotted != OID_SIGNED_DATA:
        raise ValueError("payload is neither an X.509 certificate nor PKCS#7 SignedData")
    out = []
    if ci["content"]["certificates"].native is not None:
        for choice in ci["content"]["certificates"]:
            if choice.name == "certificate":
                out.append(x509.load_der_x509_certificate(choice.chosen.dump()))
    return out


@dataclass
class _Net:
    offline: bool
    allow_http: bool
    allow_private_network: bool
    timeout: float
    transport: Transport | None


def _policy_skip(net: _Net, kind: str, url: str, warnings: list[str]) -> tuple[bool, tuple[str, ...] | None]:
    """(True, None) when the certificate-embedded URL is blocked (warning recorded); otherwise
    (False, validated addresses to pin for the fetch). DNS failures raise TransportError."""
    reason, addrs = url_policy_check(url, net.allow_http, net.allow_private_network)
    if reason is None:
        return False, addrs
    warnings.append(f"Skipped {kind} URL {url}: {reason}")
    return True, None


def _verify_chain(
    tsu: x509.Certificate,
    embedded: list[x509.Certificate],
    root: x509.Certificate,
    gen_time: datetime.datetime,
    allow_aia: bool,
    net: _Net,
    warnings: list[str],
) -> tuple[x509.Certificate, int]:
    try:
        root_bc = root.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
    except x509.ExtensionNotFound as exc:
        raise _VerificationError("Trust anchor missing BasicConstraints") from exc
    if not root_bc.ca:
        raise _VerificationError("Trust anchor BasicConstraints CA is FALSE")
    try:
        if not root.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value.key_cert_sign:
            raise _VerificationError("Trust anchor KeyUsage missing keyCertSign")
    except x509.ExtensionNotFound:
        pass
    if not _valid_at(root, gen_time):
        raise _VerificationError("genTime outside Root CA validity window")
    if not _issued_by(root, root):
        raise _VerificationError("Root CA self-signature invalid")

    root_der = _der(root)
    pool: list[tuple[x509.Certificate, bytes]] = []
    pool_ders = {_der(tsu), root_der}
    for c in embedded:
        d = _der(c)
        if d not in pool_ders:
            pool_ders.add(d)
            pool.append((c, d))

    state = {"budget": MAX_AIA_FETCHES, "transport_err": None}
    fetched: set[str] = set()

    def fetch_aia(current: x509.Certificate) -> bool:
        added = False
        for url in _uris(current, ExtensionOID.AUTHORITY_INFORMATION_ACCESS, AuthorityInformationAccessOID.CA_ISSUERS):
            if url in fetched:
                continue
            fetched.add(url)
            try:
                skip, addrs = _policy_skip(net, "AIA caIssuers", url, warnings)
                if skip:
                    continue
                if state["budget"] <= 0:
                    break
                state["budget"] -= 1
                raw = fetch(net.transport, "GET", url, MAX_HTTP_BYTES, net.timeout, pinned_addresses=addrs)
            except TransportError as exc:
                state["transport_err"] = str(exc)
                continue
            try:
                bundle = _parse_cert_bundle(raw)
            except Exception as exc:
                warnings.append(f"Ignored unusable AIA caIssuers response ({url}): {exc}")
                continue
            new = False
            for c in bundle:
                d = _der(c)
                if d not in pool_ders:
                    pool_ders.add(d)
                    pool.append((c, d))
                    new = True
            if new:
                warnings.append(f"Fetched missing intermediate CA via AIA caIssuers ({url})")
                added = True
        return added

    def acceptable(child: x509.Certificate, cand: x509.Certificate, ca_below: int) -> bool:
        if not _issued_by(child, cand):
            return False
        try:
            bc = cand.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        except x509.ExtensionNotFound:
            return False
        if not bc.ca or (bc.path_length is not None and ca_below > bc.path_length):
            return False
        try:
            if not cand.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value.key_cert_sign:
                return False
        except x509.ExtensionNotFound:
            pass
        return _valid_at(cand, gen_time)

    def dfs(current: x509.Certificate, chain: list[x509.Certificate], chain_ders: set[bytes]) -> list[x509.Certificate] | None:
        intermediates = len(chain) - 1
        if _issued_by(current, root) and (root_bc.path_length is None or intermediates <= root_bc.path_length):
            return chain + [root]
        if intermediates >= MAX_CHAIN_INTERMEDIATES:
            return None
        issuer_der = _names(current)[0]
        tried: set[bytes] = set()
        while True:
            for cand, d in list(pool):
                if d in tried or d in chain_ders or _names(cand)[1] != issuer_der:
                    continue
                tried.add(d)
                if not acceptable(current, cand, intermediates):
                    continue
                found = dfs(cand, chain + [cand], chain_ders | {d})
                if found:
                    return found
            if not (allow_aia and fetch_aia(current)):
                return None

    chain = dfs(tsu, [tsu], {_der(tsu)})
    if chain is None:
        if state["transport_err"] is not None:
            raise TransportError(f"Cannot build X.509 chain: AIA caIssuers fetch failed: {state['transport_err']}")
        raise _VerificationError("Cannot build verified X.509 chain from TSU certificate to trust anchor")
    return chain[1], len(chain)


# ----------------------------------------------------------------------------------------------
# RFC 4514 subject rendering (§10)
# ----------------------------------------------------------------------------------------------

_SHORT_NAMES = {
    "2.5.4.3": "CN", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C",
    "2.5.4.9": "STREET", "0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID",
}


def _escape_rfc4514(v: str) -> str:
    out = []
    for ch in v:
        if ch in '\\"+,;<>':
            out.append("\\" + ch)
        elif ch == "\x00":
            out.append("\\00")
        else:
            out.append(ch)
    s = "".join(out)
    if s.startswith((" ", "#")):
        s = "\\" + s
    if s.endswith(" ") and not s.endswith("\\ "):
        s = s[:-1] + "\\ "
    return s


def rfc4514(name_der: bytes) -> str:
    name = a_x509.Name.load(name_der)
    rdns = []
    for rdn in name.chosen:
        parts = []
        for atv in rdn:
            oid = atv["type"].dotted
            val = atv["value"]
            key = _SHORT_NAMES.get(oid, oid)
            native = val.native
            if isinstance(native, str):
                parts.append(f"{key}={_escape_rfc4514(native)}")
            else:
                parts.append(f"{key}=#{val.dump().hex()}")
        rdns.append("+".join(parts))
    return ",".join(reversed(rdns))


# ----------------------------------------------------------------------------------------------
# Revocation (§9)
# ----------------------------------------------------------------------------------------------

def _spki_key_sha1(cert: x509.Certificate) -> bytes:
    spki = a_x509.Certificate.load(_der(cert))["tbs_certificate"]["subject_public_key_info"]
    return hashlib.sha1(spki["public_key"].contents[1:]).digest()


def _resolve_ocsp_signer(resp: ocsp.OCSPResponse, issuer: x509.Certificate, now: datetime.datetime) -> x509.Certificate:
    def matches(c: x509.Certificate) -> bool:
        if resp.responder_name is not None:
            return _names(c)[1] == resp.responder_name.public_bytes()
        if resp.responder_key_hash is not None:
            return hmac.compare_digest(_spki_key_sha1(c), resp.responder_key_hash)
        return False

    if matches(issuer):
        return issuer
    for cand in resp.certificates:
        if not matches(cand):
            continue
        if not _issued_by(cand, issuer):
            raise _VerificationError("OCSP responder certificate is not issued by the TSU issuer")
        if not _valid_at(cand, now):
            raise _VerificationError("OCSP responder certificate expired or not yet valid")
        try:
            if not cand.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value.digital_signature:
                raise _VerificationError("OCSP responder certificate missing digitalSignature KeyUsage")
        except x509.ExtensionNotFound:
            pass
        try:
            eku = cand.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        except x509.ExtensionNotFound as exc:
            raise _VerificationError("OCSP responder certificate missing ExtendedKeyUsage") from exc
        if ExtendedKeyUsageOID.OCSP_SIGNING not in eku:
            raise _VerificationError("OCSP responder certificate missing id-kp-OCSPSigning EKU")
        try:
            cand.extensions.get_extension_for_oid(OID_OCSP_NO_CHECK)
        except x509.ExtensionNotFound as exc:
            raise _VerificationError("OCSP responder certificate missing id-pkix-ocsp-nocheck extension") from exc
        return cand
    raise _VerificationError("No valid OCSP responder certificate matching ResponderID")


def _check_ocsp(tsu: x509.Certificate, issuer: x509.Certificate, url: str, net: _Net,
                pinned_addresses: tuple[str, ...] | None = None) -> RevocationInfo:
    req = ocsp.OCSPRequestBuilder().add_certificate(tsu, issuer, hashes.SHA1()).build()
    body = fetch(net.transport, "POST", url, MAX_HTTP_BYTES, net.timeout,
                 req.public_bytes(serialization.Encoding.DER), "application/ocsp-request",
                 pinned_addresses=pinned_addresses)
    try:
        resp = ocsp.load_der_ocsp_response(body)
    except Exception as exc:
        raise _VerificationError(f"Malformed OCSPResponse DER: {exc}") from exc
    if resp.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        raise _VerificationError(f"OCSP responder returned non-successful status: {resp.response_status.name}")
    now = datetime.datetime.now(datetime.timezone.utc)
    signer = _resolve_ocsp_signer(resp, issuer, now)
    if not isinstance(resp.signature_hash_algorithm, ALLOWED_SIG_HASHES):
        raise _VerificationError(f"Disallowed OCSP signature hash algorithm: {resp.signature_hash_algorithm}")
    _verify_key_signature(signer.public_key(), resp.signature, resp.tbs_response_bytes, resp.signature_hash_algorithm)
    if (
        not isinstance(resp.hash_algorithm, hashes.SHA1)
        or not hmac.compare_digest(resp.issuer_name_hash, hashlib.sha1(_names(issuer)[1]).digest())
        or not hmac.compare_digest(resp.issuer_key_hash, _spki_key_sha1(issuer))
        or resp.serial_number != tsu.serial_number
    ):
        raise _VerificationError("OCSP response CertID does not match TSU certificate and issuer")
    if resp.this_update_utc is None or resp.this_update_utc > now + CLOCK_SKEW:
        raise _VerificationError("OCSP thisUpdate missing or in the future")
    if resp.next_update_utc is None:
        raise _VerificationError("OCSP response missing mandatory nextUpdate")
    if now - CLOCK_SKEW > resp.next_update_utc:
        raise _VerificationError(f"OCSP response expired at {_iso_seconds(resp.next_update_utc)}")
    if resp.certificate_status == ocsp.OCSPCertStatus.REVOKED:
        raise _VerificationError(f"TSU certificate is REVOKED via OCSP (at {_iso_seconds(resp.revocation_time_utc)})")
    if resp.certificate_status != ocsp.OCSPCertStatus.GOOD:
        raise _VerificationError("OCSP responder returned UNKNOWN status for TSU certificate")
    return RevocationInfo("ocsp", "good", url, _iso_seconds(resp.this_update_utc), _iso_seconds(resp.next_update_utc), False)


def _check_crl(tsu: x509.Certificate, issuer: x509.Certificate, crl_bytes: bytes, source: str, fallback: bool) -> RevocationInfo:
    try:
        crl = _load_crl_auto(crl_bytes)
        crl_issuer = a_crl.CertificateList.load(crl.public_bytes(serialization.Encoding.DER))["tbs_cert_list"]["issuer"].dump()
    except Exception as exc:
        raise _VerificationError(f"Malformed CRL ({source}): {exc}") from exc
    if crl_issuer != _names(issuer)[1]:
        raise _VerificationError("CRL issuer does not match TSU issuer subject")
    try:
        if not issuer.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value.crl_sign:
            raise _VerificationError("TSU issuer certificate missing cRLSign KeyUsage")
    except x509.ExtensionNotFound:
        pass
    if not isinstance(crl.signature_hash_algorithm, ALLOWED_SIG_HASHES):
        raise _VerificationError(f"Disallowed CRL signature hash algorithm: {crl.signature_hash_algorithm}")
    if not crl.is_signature_valid(issuer.public_key()):
        raise _VerificationError("CRL signature is NOT valid under issuer CA")
    try:
        crl.extensions.get_extension_for_oid(ExtensionOID.DELTA_CRL_INDICATOR)
        raise _VerificationError("Delta CRL is not accepted as a full revocation list")
    except x509.ExtensionNotFound:
        pass
    try:
        idp = crl.extensions.get_extension_for_oid(ExtensionOID.ISSUING_DISTRIBUTION_POINT).value
        if (idp.full_name or idp.relative_name or idp.indirect_crl or idp.only_contains_ca_certs
                or idp.only_contains_attribute_certs or idp.only_some_reasons):
            raise _VerificationError("CRL IssuingDistributionPoint restricts scope (partitioned/indirect/CA-only/reason-subset)")
    except x509.ExtensionNotFound:
        pass
    now = datetime.datetime.now(datetime.timezone.utc)
    if crl.last_update_utc > now + CLOCK_SKEW:
        raise _VerificationError("CRL thisUpdate is in the future")
    if crl.next_update_utc is None:
        raise _VerificationError("CRL missing mandatory nextUpdate")
    if now - CLOCK_SKEW > crl.next_update_utc:
        raise _VerificationError(f"CRL expired at {_iso_seconds(crl.next_update_utc)}")
    revoked = crl.get_revoked_certificate_by_serial_number(tsu.serial_number)
    if revoked is not None:
        raise _VerificationError(f"TSU certificate is REVOKED in CRL (at {_iso_seconds(revoked.revocation_date_utc)})")
    return RevocationInfo("crl", "good", source, _iso_seconds(crl.last_update_utc), _iso_seconds(crl.next_update_utc), fallback)


def _select_url(net: _Net, override: str | None, embedded: list[str], kind: str, default: str,
                warnings: list[str]) -> tuple[str, tuple[str, ...] | None]:
    """override -> first certificate-embedded URL (subject to network policy) -> default.

    Returns (url, validated addresses to pin), with addresses None for caller-configured or
    default URLs (trusted configuration, no certificate-URL policy applied)."""
    if override:
        return override, None
    if embedded:
        skip, addrs = _policy_skip(net, kind, embedded[0], warnings)
        if not skip:
            return embedded[0], addrs
    return default, None


# ----------------------------------------------------------------------------------------------
# Public API
# ----------------------------------------------------------------------------------------------

def verify(
    *,
    token: bytes | None = None,
    data: bytes | None = None,
    stream: BinaryIO | None = None,
    digest: bytes | None = None,
    nonce: str | None = None,
    policy_oid: str = DEFAULT_POLICY_OID,
    ca: bytes | None = None,
    ocsp_url: str | None = None,
    crl_url: str | None = None,
    offline_crl: bytes | None = None,
    offline: bool = False,
    allow_http: bool = False,
    allow_private_network: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
    transport: Transport | None = None,
) -> VerifyResult:
    """
    Verify an RFC 3161 TimeStampToken entirely in memory across all 7 mandatory checks.
    Never touches the filesystem, never prints, and never raises for usage/transport/verification failures.
    """
    res = VerifyResult(valid=False, exit_code=2)

    def fail(exit_code: int, category: str, step: str, message: str) -> VerifyResult:
        res.valid = False
        res.exit_code = exit_code
        if step in ("structure", "cmsSignature", "messageImprint", "policyAndNonce", "tsuProfile", "certChain", "revocation"):
            res.checks[step] = CheckResult(passed=False, detail=message)
        res.error = ErrorInfo(category=category, step=step, message=message)
        return res

    if token is None:
        return fail(1, "usage", "input", "token is required")
    if _input_count(data, stream, digest) != 1:
        return fail(1, "usage", "input", "Specify exactly one of data, stream, or digest")
    expected_nonce: int | None = None
    if nonce is not None:
        if not NONCE_RE.fullmatch(nonce):
            return fail(1, "usage", "input", f"Invalid nonce hex: {nonce!r}")
        expected_nonce = int(nonce[2:] if nonce[:2] in ("0x", "0X") else nonce, 16)
    for label, url in (("ocspUrl", ocsp_url), ("crlUrl", crl_url)):
        if url is not None and not is_http_url(url):
            return fail(1, "usage", "input", f"Invalid {label}: unsupported URL scheme")
    if offline and (ca is None or offline_crl is None):
        return fail(1, "usage", "input", "Offline mode requires ca and offlineCrl")
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        return fail(1, "usage", "input", "timeout must be positive and at most 600s")
    if not math.isfinite(timeout) or not 0 < timeout <= MAX_TIMEOUT:
        return fail(1, "usage", "input", "timeout must be positive and at most 600s")

    net = _Net(offline, allow_http, allow_private_network, timeout, transport)

    if ca is not None:
        try:
            root = _load_cert_auto(bytes(ca))
        except Exception as exc:
            return fail(1, "usage", "trustAnchor", f"Cannot parse Root CA certificate: {exc}")
    else:
        try:
            root_bytes = fetch(transport, "GET", DEFAULT_CA_URL, MAX_HTTP_BYTES, timeout)
        except TransportError as exc:
            return fail(1, "transport", "trustAnchor", f"Cannot fetch Root CA: {exc}")
        try:
            root = _load_cert_auto(root_bytes)
        except Exception as exc:
            return fail(2, "verification", "trustAnchor", f"Cannot parse fetched Root CA certificate: {exc}")
        spki = root.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        got = hashlib.sha256(spki).hexdigest()
        if not hmac.compare_digest(got, DEFAULT_ROOT_SPKI_PIN):
            return fail(2, "verification", "trustAnchor",
                        f"Auto-fetched Root CA SPKI pin mismatch: got={got} expected={DEFAULT_ROOT_SPKI_PIN}")

    step = "structure"
    try:
        pt = parse_token(bytes(token))
        res.serial = _fmt_int(pt.tst_info["serial_number"].native)
        res.gen_time = _iso_millis(pt.gen_time)
        res.checks["structure"] = CheckResult(True, "valid CMS SignedData / TSTInfo")

        step = "cmsSignature"
        signer = find_signer(pt)
        verify_cms_signature(pt, signer)
        res.checks["cmsSignature"] = CheckResult(True, "CMS signature & ESSCertIDv2 valid")

        step = "messageImprint"
        imprint = pt.tst_info["message_imprint"]
        imprint_oid = imprint["hash_algorithm"]["algorithm"].dotted
        if imprint_oid not in ALLOWED_HASH_OIDS:
            raise _VerificationError(f"Unsupported messageImprint hash OID: {imprint_oid}")
        hash_name = ALLOWED_HASH_OIDS[imprint_oid][0]
        label = HASH_LABELS[hash_name]
        token_digest = imprint["hashed_message"].native
        res.hash_algorithm = label
        res.imprint = token_digest.hex()
        try:
            expected = _hash_input(hash_name, data, stream, digest)
        except Exception as exc:
            return fail(1, "io", "messageImprint", f"Cannot read input stream: {exc}")
        if not hmac.compare_digest(token_digest, expected):
            raise _VerificationError(f"messageImprint mismatch: token={token_digest.hex()} input={expected.hex()}")
        res.checks["messageImprint"] = CheckResult(True, f"{label} matches ({expected.hex()[:16]}...)")

        step = "policyAndNonce"
        token_policy = pt.tst_info["policy"].dotted
        token_nonce = pt.tst_info["nonce"].native
        res.policy = token_policy
        res.nonce = _fmt_int(token_nonce) if token_nonce is not None else None
        if token_policy != policy_oid:
            raise _VerificationError(f"Policy OID mismatch: token={token_policy} expected={policy_oid}")
        if expected_nonce is not None:
            if token_nonce is None or token_nonce != expected_nonce:
                got = _fmt_int(token_nonce) if token_nonce is not None else "none"
                raise _VerificationError(f"Nonce mismatch: expected={expected_nonce:x} token={got}")
            nonce_note = f"nonce={expected_nonce:016x}"
        else:
            nonce_note = f"nonce={'present' if token_nonce is not None else 'none'} (unchecked)"
        res.checks["policyAndNonce"] = CheckResult(True, f"policy={token_policy}, {nonce_note}")

        step = "tsuProfile"
        _check_tsu_profile(signer, pt.gen_time)
        res.checks["tsuProfile"] = CheckResult(
            True, f"CA:FALSE, critical-only timeStamping EKU, KeyUsage & validity at {res.gen_time}")

        step = "certChain"
        issuer, chain_len = _verify_chain(signer, pt.certs, root, pt.gen_time,
                                          allow_aia=offline_crl is None and not offline, net=net, warnings=res.warnings)
        root_subject = rfc4514(_names(root)[1])
        res.chain_length = chain_len
        res.root_subject = root_subject
        res.checks["certChain"] = CheckResult(True, f"{chain_len}-cert chain verified against {root_subject}")

        step = "revocation"
        if offline_crl is not None:
            rev = _check_crl(signer, issuer, bytes(offline_crl), "offline-memory", False)
        else:
            ocsp_target, ocsp_addrs = _select_url(net, ocsp_url, _uris(signer, ExtensionOID.AUTHORITY_INFORMATION_ACCESS,
                                                                       AuthorityInformationAccessOID.OCSP),
                                                   "AIA OCSP", DEFAULT_OCSP_URL, res.warnings)
            try:
                rev = _check_ocsp(signer, issuer, ocsp_target, net, ocsp_addrs)
            except TransportError as exc:
                crl_target, crl_addrs = _select_url(net, crl_url, _uris(signer, ExtensionOID.CRL_DISTRIBUTION_POINTS),
                                                    "CRL distribution point", DEFAULT_CRL_URL, res.warnings)
                res.warnings.append(f"OCSP transport unavailable ({exc}); fell back to CRL {crl_target}")
                crl_bytes = fetch(transport, "GET", crl_target, MAX_CRL_HTTP_BYTES, timeout,
                                  pinned_addresses=crl_addrs)
                rev = _check_crl(signer, issuer, crl_bytes, crl_target, True)
        res.revocation = rev
        if rev.method == "ocsp":
            detail = f"OCSP good (thisUpdate={rev.this_update}, nextUpdate={rev.next_update})"
        else:
            detail = f"CRL good ({rev.source}, nextUpdate={rev.next_update})"
        res.checks["revocation"] = CheckResult(True, detail)
        res.valid = True
        res.exit_code = 0
        res.error = None
        return res
    except TransportError as exc:
        return fail(1, "transport", step, str(exc))
    except _VerificationError as exc:
        return fail(2, "verification", step, str(exc))
    except Exception as exc:
        return fail(2, "verification", step, f"{type(exc).__name__}: {exc}")
