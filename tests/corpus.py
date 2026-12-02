"""
Synthetic PKI, local HTTP fixtures and the adversarial/differential case corpus.

Every case is executed against every language harness by `run_suite.py --suite corpus`.
Each case pins the expected exit code / error category / step (docs/sdk-contract.md) and the
runner additionally diffs the normalized JSON of all languages against each other.

Tokens are assembled with a hand-written DER encoder so that non-DER encodings, unsorted SETs,
algorithm confusion and similar malformations can be produced byte-exactly.
"""

from __future__ import annotations

import datetime
import hashlib
import http.server
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from asn1crypto import ocsp as a_ocsp
from asn1crypto import tsp as a_tsp
from asn1crypto import x509 as a_x509
from asn1crypto import crl as a_crl
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.name import _ASN1Type
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID

DEFAULT_POLICY = "0.4.0.2023.1.1"
DATA = "fidelir-corpus"

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_DATA = "1.2.840.113549.1.7.1"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SIGNING_TIME = "1.2.840.113549.1.9.5"
OID_SIGNING_CERT_V2 = "1.2.840.113549.1.9.16.2.47"

HASH_OID = {
    "md5": "1.2.840.113549.2.5",
    "sha1": "1.3.14.3.2.26",
    "sha256": "2.16.840.1.101.3.4.2.1",
    "sha384": "2.16.840.1.101.3.4.2.2",
    "sha512": "2.16.840.1.101.3.4.2.3",
}
HASH_OBJ = {
    "md5": hashes.MD5(),
    "sha1": hashes.SHA1(),
    "sha256": hashes.SHA256(),
    "sha384": hashes.SHA384(),
    "sha512": hashes.SHA512(),
}
RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
SIG_OID = {
    ("rsa", "md5"): "1.2.840.113549.1.1.4",
    ("rsa", "sha1"): "1.2.840.113549.1.1.5",
    ("rsa", "sha256"): "1.2.840.113549.1.1.11",
    ("rsa", "sha384"): "1.2.840.113549.1.1.12",
    ("rsa", "sha512"): "1.2.840.113549.1.1.13",
    ("ec", "sha1"): "1.2.840.10045.4.1",
    ("ec", "sha256"): "1.2.840.10045.4.3.2",
    ("ec", "sha384"): "1.2.840.10045.4.3.3",
    ("ec", "sha512"): "1.2.840.10045.4.3.4",
}
FAIL_INFO_BITS = {
    "badAlg": 0, "badRequest": 2, "badDataFormat": 5, "timeNotAvailable": 14,
    "unacceptedPolicy": 15, "unacceptedExtension": 16, "addInfoNotAvailable": 17, "systemFailure": 25,
}


# ----------------------------------------------------------------------------------------------
# Minimal DER encoder
# ----------------------------------------------------------------------------------------------

def enc_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + enc_len(len(body)) + body


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def der_set(*parts: bytes, sort: bool = True) -> bytes:
    items = sorted(parts) if sort else list(parts)
    return tlv(0x31, b"".join(items))


def oid(dotted: str) -> bytes:
    arcs = [int(x) for x in dotted.split(".")]
    body = bytearray([arcs[0] * 40 + arcs[1]]) if arcs[0] < 2 else bytearray()
    rest = arcs[2:] if arcs[0] < 2 else [arcs[0] * 40 + arcs[1]] + arcs[2:]
    for a in rest:
        chunk = [a & 0x7F]
        a >>= 7
        while a:
            chunk.append(0x80 | (a & 0x7F))
            a >>= 7
        body.extend(reversed(chunk))
    return tlv(0x06, bytes(body))


def integer(n: int) -> bytes:
    if n >= 0:
        length = n.bit_length() // 8 + 1
    else:
        length = (-n - 1).bit_length() // 8 + 1
    return tlv(0x02, n.to_bytes(length, "big", signed=True))


def octet(b: bytes) -> bytes:
    return tlv(0x04, b)


NULL = b"\x05\x00"


def gentime(s: str) -> bytes:
    return tlv(0x18, s.encode("ascii"))


def utf8(s: str) -> bytes:
    return tlv(0x0C, s.encode("utf-8"))


def alg_id(dotted: str, params: bytes | None = NULL) -> bytes:
    return seq(oid(dotted), params) if params is not None else seq(oid(dotted))


def bit_string_named(bits: list[int]) -> bytes:
    if not bits:
        return tlv(0x03, b"\x00")
    top = max(bits)
    out = bytearray(top // 8 + 1)
    for b in bits:
        out[b // 8] |= 0x80 >> (b % 8)
    return tlv(0x03, bytes([7 - (top % 8)]) + bytes(out))


def header_len(der: bytes) -> int:
    l0 = der[1]
    return 2 if l0 < 0x80 else 2 + (l0 & 0x7F)


def to_indefinite(der: bytes) -> bytes:
    return bytes([der[0], 0x80]) + der[header_len(der):] + b"\x00\x00"


def to_nonminimal_length(der: bytes) -> bytes:
    body = der[header_len(der):]
    n = len(body)
    b = b"\x00" + n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    return bytes([der[0], 0x80 | len(b)]) + b + body


def cert_der(c: x509.Certificate) -> bytes:
    return c.public_bytes(serialization.Encoding.DER)


def key_kind(key) -> str:
    return "ec" if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)) else "rsa"


def raw_sign(key, data: bytes, hash_name: str) -> bytes:
    h = HASH_OBJ[hash_name]
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.sign(data, ec.ECDSA(h))
    return key.sign(data, padding.PKCS1v15(), h)


def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)


def gen_time_str(t: datetime.datetime, millis: int = 402) -> str:
    frac = f"{millis:03d}".rstrip("0")
    return t.strftime("%Y%m%d%H%M%S") + (f".{frac}" if frac else "") + "Z"


# ----------------------------------------------------------------------------------------------
# Synthetic PKI
# ----------------------------------------------------------------------------------------------

def name(cn: str, extra: bool = False, cn_type: _ASN1Type | None = None) -> x509.Name:
    attrs = [x509.NameAttribute(NameOID.COUNTRY_NAME, "MD")]
    if extra:
        attrs += [
            x509.NameAttribute(NameOID.LOCALITY_NAME, "Chișinău"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Fidelir, Test+QA"),
            x509.NameAttribute(x509.ObjectIdentifier("2.5.4.97"), "NTRMD-1"),
        ]
    else:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Fidelir Test"))
    if cn_type is not None:
        attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn, _type=cn_type))
    else:
        attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    return x509.Name(attrs)


def make_cert(
    subject: x509.Name,
    pub,
    issuer: x509.Name,
    issuer_key,
    nb: datetime.datetime,
    na: datetime.datetime,
    *,
    serial: int | None = None,
    ca: bool | None = False,
    path_length: int | None = None,
    ku: dict[str, bool] | None = None,
    eku: list | None = None,
    eku_critical: bool = True,
    aia_issuers: list[str] | None = None,
    aia_ocsp: list[str] | None = None,
    cdp: list[str] | None = None,
    nocheck: bool = False,
    sig_hash: str = "sha256",
) -> x509.Certificate:
    b = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(pub)
        .serial_number(serial if serial is not None else x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
    )
    if ca is not None:
        b = b.add_extension(x509.BasicConstraints(ca=ca, path_length=path_length if ca else None), critical=True)
    if ku is not None:
        kw = dict(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False,
                  key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False)
        kw.update(ku)
        b = b.add_extension(x509.KeyUsage(**kw), critical=True)
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=eku_critical)
    b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
    ads = [x509.AccessDescription(AuthorityInformationAccessOID.CA_ISSUERS, x509.UniformResourceIdentifier(u)) for u in aia_issuers or []]
    ads += [x509.AccessDescription(AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(u)) for u in aia_ocsp or []]
    if ads:
        b = b.add_extension(x509.AuthorityInformationAccess(ads), critical=False)
    if cdp:
        b = b.add_extension(x509.CRLDistributionPoints([
            x509.DistributionPoint(full_name=[x509.UniformResourceIdentifier(u)], relative_name=None, reasons=None, crl_issuer=None)
            for u in cdp
        ]), critical=False)
    if nocheck:
        b = b.add_extension(x509.OCSPNoCheck(), critical=False)
    cert = b.sign(issuer_key, hashes.SHA256())
    if sig_hash != "sha256":
        cert = x509.load_der_x509_certificate(resign(cert_der(cert), a_x509.Certificate, "tbs_certificate", issuer_key, sig_hash))
    return cert


def resign(der: bytes, spec, tbs_field: str, key, hash_name: str) -> bytes:
    """Re-sign a certificate or CRL with an arbitrary (also weak) hash, bypassing builder policy."""
    obj = spec.load(der)
    kind = key_kind(key)
    alg = {"ec": f"{hash_name}_ecdsa", "rsa": f"{hash_name}_rsa"}[kind]
    tbs = obj[tbs_field]
    tbs["signature"] = {"algorithm": alg}
    tbs_der = tbs.dump(force=True)
    sig_oid = SIG_OID[(kind, hash_name)]
    alg_der = alg_id(sig_oid, NULL if kind == "rsa" else None)
    return seq(tbs_der, alg_der, tlv(0x03, b"\x00" + raw_sign(key, tbs_der, hash_name)))


CA_KU = {"key_cert_sign": True, "crl_sign": True}
TSU_KU = {"digital_signature": True}
TS_EKU = [ExtendedKeyUsageOID.TIME_STAMPING]


@dataclass
class Signer:
    cert: x509.Certificate
    key: object


@dataclass
class Case:
    id: str
    args: list[str]
    rc: int | tuple[int, ...]
    category: str | None = None
    step: str | tuple[str, ...] | None = None
    checks: list[Callable[[dict], str | None]] = field(default_factory=list)
    hits: dict[str, tuple[str, int]] = field(default_factory=dict)
    live: bool = False
    out_file: bool = False
    compare_message: bool = False


# --- check helpers -----------------------------------------------------------------------------

def eq(path: str, value) -> Callable[[dict], str | None]:
    def f(obj: dict) -> str | None:
        cur = obj
        for p in path.split("."):
            if not isinstance(cur, dict):
                return f"{path}: missing"
            cur = cur.get(p)
        return None if cur == value else f"{path}={cur!r} expected {value!r}"
    return f


def warning_has(substr: str) -> Callable[[dict], str | None]:
    def f(obj: dict) -> str | None:
        ws = obj.get("warnings") or []
        return None if any(substr in w for w in ws) else f"no warning containing {substr!r} in {ws}"
    return f


def message_eq(text: str) -> Callable[[dict], str | None]:
    def f(obj: dict) -> str | None:
        m = (obj.get("error") or {}).get("message")
        return None if m == text else f"message={m!r} expected {text!r}"
    return f


class Corpus:
    """Builds the synthetic PKI, serves it over HTTP on 127.0.0.1 and produces the case list."""

    def __init__(self, work_dir: Path) -> None:
        self.dir = work_dir / "corpus"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.hits: dict[str, int] = {}
        self._lock = threading.Lock()
        self.get_routes: dict[str, Callable[[], tuple[int, dict[str, str], bytes]]] = {}
        self.post_routes: dict[str, Callable[[bytes], tuple[int, dict[str, str], bytes]]] = {}
        self._start_server()
        self._build_pki()
        self._build_routes()
        self.cases = self._build_cases()

    # ------------------------------------------------------------------ server
    def _start_server(self) -> None:
        corpus = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                return

            def _count(self) -> None:
                with corpus._lock:
                    corpus.hits[self.path] = corpus.hits.get(self.path, 0) + 1

            def _send(self, code: int, hdrs: dict[str, str], body: bytes) -> None:
                self.send_response(code)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _chunked(self, ctype: str) -> None:
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                chunk = b"A" * 65536
                try:
                    for _ in range(40):
                        self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                    self.wfile.write(b"0\r\n\r\n")
                except OSError:
                    pass

            def do_GET(self) -> None:
                self._count()
                if self.path == "/chunked-oversize":
                    return self._chunked("application/pkix-cert")
                fn = corpus.get_routes.get(self.path)
                if fn is None:
                    return self._send(404, {}, b"")
                self._send(*fn())

            def do_POST(self) -> None:
                self._count()
                n = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(n) if n > 0 else b""
                if self.path == "/tsa-chunked-oversize":
                    return self._chunked("application/timestamp-reply")
                fn = corpus.post_routes.get(self.path)
                if fn is None:
                    return self._send(404, {}, b"")
                try:
                    self._send(*fn(body))
                except Exception:
                    self._send(500, {}, b"")

        class Server(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address) -> None:
                pass  # clients abort oversize/redirect responses by design

        self.server = Server(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def hit_count(self, path: str) -> int:
        with self._lock:
            return self.hits.get(path, 0)

    # ------------------------------------------------------------------ PKI
    def _build_pki(self) -> None:
        B = self.base
        now = utc_now()
        self.now = now
        long_nb, long_na = now - datetime.timedelta(days=365), now + datetime.timedelta(days=365)
        nb, na = now - datetime.timedelta(days=30), now + datetime.timedelta(days=90)
        self.tsu_nb = nb

        self.root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.root_name = name("Corpus Root CA", extra=True)
        self.root = make_cert(self.root_name, self.root_key.public_key(), self.root_name, self.root_key, long_nb, long_na,
                              serial=1, ca=True, ku=CA_KU)
        self.root_subject = self.root_name.rfc4514_string()

        self.int_key = ec.generate_private_key(ec.SECP256R1())
        self.int_name = name("Corpus Int CA")
        self.int = make_cert(self.int_name, self.int_key.public_key(), self.root_name, self.root_key, long_nb, long_na,
                             serial=2, ca=True, path_length=0, ku=CA_KU)
        self.int_decoy = make_cert(self.int_name, self.int_key.public_key(), self.root_name, self.root_key,
                                   now - datetime.timedelta(days=400), now - datetime.timedelta(days=200),
                                   serial=3, ca=True, path_length=0, ku=CA_KU)

        def tsu(tag: str, key=None, *, issuer: Signer | None = None, aia=None, ocsp=None, crl=None, **kw) -> Signer:
            k = key or ec.generate_private_key(ec.SECP256R1())
            iss = issuer or Signer(self.int, self.int_key)
            opts = dict(ca=False, ku=TSU_KU, eku=TS_EKU,
                        aia_issuers=[aia if aia is not None else f"{B}/int.cer"],
                        aia_ocsp=[ocsp if ocsp is not None else f"{B}/ocsp-good"],
                        cdp=[crl if crl is not None else f"{B}/int.crl"])
            opts.update(kw)
            issuer_name = kw.pop("issuer_name", None) or iss.cert.subject
            opts.pop("issuer_name", None)
            c = make_cert(name(f"Corpus TSU {tag}"), k.public_key(), issuer_name, iss.key, nb, na, serial=0x0A1B, **opts)
            return Signer(c, k)

        self.tsu = tsu("ec")
        self.tsu_rsa = tsu("rsa2048", rsa.generate_private_key(public_exponent=65537, key_size=2048))
        self.tsu_rsa4096 = tsu("rsa4096", rsa.generate_private_key(public_exponent=65537, key_size=4096))
        self.tsu_rsa8192 = tsu("rsa8192", rsa.generate_private_key(public_exponent=65537, key_size=8192))
        self.tsu_p384 = tsu("p384", ec.generate_private_key(ec.SECP384R1()))
        self.tsu_p521 = tsu("p521", ec.generate_private_key(ec.SECP521R1()))
        self.tsu_badaia = tsu("badaia", aia=f"{B}/aia-500")
        self.tsu_p7c = tsu("p7c", aia=f"{B}/int.p7c")
        self.tsu_pem = tsu("pem", aia=f"{B}/int-bundle.pem")
        self.tsu_oversize = tsu("oversize", aia=f"{B}/chunked-oversize")
        self.tsu_redir = tsu("redir", aia=f"{B}/redir-302")
        self.tsu_filecdp = tsu("filecdp", ocsp=f"{B}/ocsp-503", crl="file:///etc/passwd")
        self.private_aia = [
            ("http://0.1.2.3/a", "0.1.2.3"), ("http://10.1.2.3/a", "10.1.2.3"), ("http://100.64.1.1/a", "100.64.1.1"),
            ("http://169.254.169.254/a", "169.254.169.254"), ("http://172.31.255.1/a", "172.31.255.1"),
            ("http://192.0.0.8/a", "192.0.0.8"), ("http://192.168.1.1/a", "192.168.1.1"), ("http://198.19.0.1/a", "198.19.0.1"),
            ("http://224.0.0.1/a", "224.0.0.1"), ("http://255.255.255.255/a", "255.255.255.255"), ("http://[::]/a", "::"),
            ("http://[FD00:0:0:0:0:0:0:1]/a", "fd00::1"), ("http://[fe80::1]/a", "fe80::1"), ("http://[fec0::1]/a", "fec0::1"),
            ("http://[ff02::1]/a", "ff02::1"), ("http://[::ffff:169.254.169.254]/a", "::ffff:169.254.169.254"),
        ]
        self.tsu_privaia = tsu("privaia", aia_issuers=[u for u, _ in self.private_aia])
        self.tsu_eku_noncrit = tsu("ekunc", eku_critical=False)
        self.tsu_eku_extra = tsu("ekux", eku=[ExtendedKeyUsageOID.TIME_STAMPING, ExtendedKeyUsageOID.CODE_SIGNING])
        self.tsu_no_eku = tsu("noeku", eku=None)
        self.tsu_ca_true = tsu("catrue", ca=True)
        self.tsu_ku_certsign = tsu("kucs", ku={"key_cert_sign": True})
        self.tsu_sha1 = tsu("sha1", sig_hash="sha1")

        # OCSP responders (delegated, issued by the intermediate)
        self.resp_key = ec.generate_private_key(ec.SECP256R1())
        self.resp = make_cert(name("Corpus OCSP Responder"), self.resp_key.public_key(), self.int_name, self.int_key, nb, na,
                              ca=False, ku=TSU_KU, eku=[ExtendedKeyUsageOID.OCSP_SIGNING], eku_critical=False, nocheck=True)
        self.resp_nocheck_missing = make_cert(name("Corpus OCSP Responder NoCheck"), self.resp_key.public_key(), self.int_name,
                                              self.int_key, nb, na, ca=False, ku=TSU_KU,
                                              eku=[ExtendedKeyUsageOID.OCSP_SIGNING], eku_critical=False)
        self.rogue_key = ec.generate_private_key(ec.SECP256R1())
        self.resp_rogue = make_cert(name("Corpus OCSP Responder"), self.rogue_key.public_key(), name("Rogue CA"), self.rogue_key,
                                    nb, na, ca=False, ku=TSU_KU, eku=[ExtendedKeyUsageOID.OCSP_SIGNING],
                                    eku_critical=False, nocheck=True)

        # Alternate hierarchies
        other_key = ec.generate_private_key(ec.SECP256R1())
        self.other_root = make_cert(name("Corpus Other Root"), other_key.public_key(), name("Corpus Other Root"), other_key,
                                    long_nb, long_na, ca=True, ku=CA_KU)

        pl_root_key = ec.generate_private_key(ec.SECP256R1())
        pl_root_name = name("Corpus PathLen0 Root")
        self.pl_root = make_cert(pl_root_name, pl_root_key.public_key(), pl_root_name, pl_root_key, long_nb, long_na,
                                 ca=True, path_length=0, ku=CA_KU)
        pl_int_key = ec.generate_private_key(ec.SECP256R1())
        self.pl_int = make_cert(name("Corpus PathLen Int"), pl_int_key.public_key(), pl_root_name, pl_root_key,
                                long_nb, long_na, ca=True, ku=CA_KU)
        self.tsu_pl = tsu("pl", issuer=Signer(self.pl_int, pl_int_key))

        nobc_key = ec.generate_private_key(ec.SECP256R1())
        self.int_nobc = make_cert(name("Corpus NoBC Int"), nobc_key.public_key(), self.root_name, self.root_key,
                                  long_nb, long_na, ca=None, ku=CA_KU)
        self.tsu_nobc = tsu("nobc", issuer=Signer(self.int_nobc, nobc_key))

        noks_key = ec.generate_private_key(ec.SECP256R1())
        self.int_noks = make_cert(name("Corpus NoKeyCertSign Int"), noks_key.public_key(), self.root_name, self.root_key,
                                  long_nb, long_na, ca=True, ku={"crl_sign": True})
        self.tsu_noks = tsu("noks", issuer=Signer(self.int_noks, noks_key))

        prn_key = ec.generate_private_key(ec.SECP256R1())
        self.int_printable = make_cert(name("Corpus Printable Int", cn_type=_ASN1Type.PrintableString), prn_key.public_key(),
                                       self.root_name, self.root_key, long_nb, long_na, ca=True, ku=CA_KU)
        self.tsu_utf8_issuer = tsu("utf8iss", issuer=Signer(self.int_printable, prn_key),
                                   issuer_name=name("Corpus Printable Int", cn_type=_ASN1Type.UTF8String))

        # Same key + subject as the main TSU, different serial (certificate substitution)
        self.tsu_twin = Signer(make_cert(self.tsu.cert.subject, self.tsu.key.public_key(), self.int_name, self.int_key, nb, na,
                                         serial=0x0B2C, ca=False, ku=TSU_KU, eku=TS_EKU, cdp=[f"{B}/int.crl"]), self.tsu.key)

        # Files
        d = self.dir
        self.f_root = d / "root.cer"
        self.f_root.write_bytes(cert_der(self.root))
        self.f_root_pem = d / "root.pem"
        self.f_root_pem.write_bytes(self.root.public_bytes(serialization.Encoding.PEM))
        self.f_other_root = d / "other_root.cer"
        self.f_other_root.write_bytes(cert_der(self.other_root))
        self.f_pl_root = d / "pl_root.cer"
        self.f_pl_root.write_bytes(cert_der(self.pl_root))

        self.crl_good = self.make_crl()
        self.f_crl = d / "int.crl"
        self.f_crl.write_bytes(self.crl_good)
        self.f_crl_pem = d / "int.crl.pem"
        self.f_crl_pem.write_bytes(
            x509.load_der_x509_crl(self.crl_good).public_bytes(serialization.Encoding.PEM))

    # ------------------------------------------------------------------ revocation material
    def make_crl(
        self,
        *,
        key=None,
        issuer: x509.Name | None = None,
        revoked: list[int] | None = None,
        this_update: datetime.datetime | None = None,
        next_update: datetime.datetime | None = None,
        hash_name: str = "sha256",
        exts: list[tuple[object, bool]] | None = None,
    ) -> bytes:
        now = self.now
        b = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(issuer or self.int_name)
            .last_update(this_update or now - datetime.timedelta(hours=1))
            .next_update(next_update or now + datetime.timedelta(days=7))
            .add_extension(x509.CRLNumber(1), critical=False)
        )
        for s in revoked or []:
            b = b.add_revoked_certificate(
                x509.RevokedCertificateBuilder().serial_number(s).revocation_date(now - datetime.timedelta(hours=2)).build())
        for ext, crit in exts or []:
            b = b.add_extension(ext, critical=crit)
        k = key or self.int_key
        der = b.sign(k, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        if hash_name != "sha256":
            der = resign(der, a_crl.CertificateList, "tbs_cert_list", k, hash_name)
        return der

    def make_crl_without_next_update(self) -> bytes:
        tbs = a_crl.TbsCertList({
            "version": "v2",
            "signature": {"algorithm": "sha256_ecdsa"},
            "issuer": a_x509.Name.load(self.int_name.public_bytes()),
            "this_update": a_x509.Time({"utc_time": self.now - datetime.timedelta(hours=1)}),
        })
        sig = raw_sign(self.int_key, tbs.dump(), "sha256")
        return a_crl.CertificateList({
            "tbs_cert_list": tbs, "signature_algorithm": {"algorithm": "sha256_ecdsa"}, "signature": sig,
        }).dump()

    def make_ocsp(
        self,
        status: str = "good",
        *,
        signer: Signer | None = None,
        include: list[x509.Certificate] | None = None,
        serial: int | None = None,
        next_update: datetime.datetime | None | bool = True,
        hash_name: str = "sha256",
        by_key: bool = False,
        resp_status: int = 0,
    ) -> bytes:
        if resp_status:
            return a_ocsp.OCSPResponse({"response_status": resp_status}).dump()
        now = self.now
        signer = signer or Signer(self.int, self.int_key)
        int_a = a_x509.Certificate.load(cert_der(self.int))
        name_hash = hashlib.sha1(int_a["tbs_certificate"]["subject"].dump()).digest()
        key_hash = hashlib.sha1(int_a["tbs_certificate"]["subject_public_key_info"]["public_key"].contents[1:]).digest()
        cid = a_ocsp.CertId({
            "hash_algorithm": {"algorithm": "sha1", "parameters": None},
            "issuer_name_hash": name_hash,
            "issuer_key_hash": key_hash,
            "serial_number": serial if serial is not None else self.tsu.cert.serial_number,
        })
        if status == "good":
            cs = a_ocsp.CertStatus("good", None)
        elif status == "revoked":
            cs = a_ocsp.CertStatus("revoked", {"revocation_time": now - datetime.timedelta(hours=1)})
        else:
            cs = a_ocsp.CertStatus("unknown", None)
        single = {"cert_id": cid, "cert_status": cs, "this_update": now - datetime.timedelta(minutes=5)}
        if next_update is True:
            single["next_update"] = now + datetime.timedelta(hours=12)
        elif isinstance(next_update, datetime.datetime):
            single["next_update"] = next_update
        signer_a = a_x509.Certificate.load(cert_der(signer.cert))
        if by_key:
            rid = a_ocsp.ResponderId("by_key", hashlib.sha1(
                signer_a["tbs_certificate"]["subject_public_key_info"]["public_key"].contents[1:]).digest())
        else:
            rid = a_ocsp.ResponderId("by_name", signer_a["tbs_certificate"]["subject"])
        rd = a_ocsp.ResponseData({
            "version": "v1", "responder_id": rid, "produced_at": now, "responses": [a_ocsp.SingleResponse(single)],
        })
        sig = raw_sign(signer.key, rd.dump(), hash_name)
        sig_alg = {"ec": f"{hash_name}_ecdsa", "rsa": f"{hash_name}_rsa"}[key_kind(signer.key)]
        basic = {"tbs_response_data": rd, "signature_algorithm": {"algorithm": sig_alg}, "signature": sig}
        if include:
            basic["certs"] = [a_x509.Certificate.load(cert_der(c)) for c in include]
        return a_ocsp.OCSPResponse({
            "response_status": "successful",
            "response_bytes": {"response_type": "basic_ocsp_response", "response": a_ocsp.BasicOCSPResponse(basic)},
        }).dump()

    # ------------------------------------------------------------------ tokens
    def make_tst(
        self,
        *,
        data: bytes = DATA.encode(),
        imprint_alg: str = "sha256",
        digest: bytes | None = None,
        policy: str = DEFAULT_POLICY,
        serial_der: bytes | None = None,
        serial: int = 0x0A1B2C3D,
        gen_time: str | None = None,
        accuracy: bytes | None = None,
        ordering: bytes | None = None,
        nonce: int | None = 0x12345678,
        version: int = 1,
        extensions: bytes | None = None,
    ) -> bytes:
        dg = digest if digest is not None else hashlib.new(imprint_alg, data).digest()
        parts = [
            integer(version),
            oid(policy),
            seq(alg_id(HASH_OID[imprint_alg]), octet(dg)),
            serial_der if serial_der is not None else integer(serial),
            gentime(gen_time or gen_time_str(self.now)),
            accuracy if accuracy is not None else seq(tlv(0x80, b"\x0a")),
        ]
        if ordering is not None:
            parts.append(ordering)
        if nonce is not None:
            parts.append(integer(nonce))
        if extensions is not None:
            parts.append(extensions)
        return seq(*parts)

    def ess_entry(self, cert: x509.Certificate, *, hash_name: str = "sha256", hash_override: bytes | None = None,
                  explicit_alg: bool = False, issuer_serial: tuple[bytes, int] | None | bool = None) -> bytes:
        h = hash_override if hash_override is not None else hashlib.new(hash_name, cert_der(cert)).digest()
        parts = []
        if hash_name != "sha256" or explicit_alg:
            parts.append(alg_id(HASH_OID[hash_name]))
        parts.append(octet(h))
        if issuer_serial is True:
            issuer_serial = (cert.issuer.public_bytes(), cert.serial_number)
        if issuer_serial:
            iss_der, ser = issuer_serial
            parts.append(seq(seq(tlv(0xA4, iss_der)), integer(ser)))
        return seq(*parts)

    def make_token(
        self,
        tst: bytes | None = None,
        *,
        signer: Signer | None = None,
        certs: list[x509.Certificate] | None = None,
        digest_alg: str = "sha256",
        sig_oid: str | None = None,
        sign_hash: str | None = None,
        sid: str = "issuer_serial",
        sid_serial: int | None = None,
        ess: list[bytes] | None = None,
        ess_missing: bool = False,
        attrs_sorted: bool = True,
        content_type_values: list[bytes] | None = None,
        dup_content_type: bool = False,
        md_override: bytes | None = None,
        no_signed_attrs: bool = False,
        tamper_sig: bool = False,
        signer_infos: int = 1,
        econtent_type: str = OID_TST_INFO,
        econtent: bytes | None = None,
        digest_algs: list[bytes] | None = None,
        digest_algs_sorted: bool = True,
        unsigned_attrs: bytes | None = None,
    ) -> bytes:
        signer = signer or self.tsu
        tst = tst if tst is not None else self.make_tst()
        econtent = econtent if econtent is not None else tst
        if certs is None:
            certs = [signer.cert, self.int]
        kind = key_kind(signer.key)
        sign_hash = sign_hash or digest_alg
        sig_oid = sig_oid or SIG_OID[(kind, digest_alg)]

        if no_signed_attrs:
            signed_bytes = econtent
            attrs_field = b""
        else:
            md = md_override if md_override is not None else hashlib.new(digest_alg, econtent).digest()
            ct_vals = content_type_values or [oid(OID_TST_INFO)]
            attrs = [seq(oid(OID_CONTENT_TYPE), der_set(*ct_vals)), seq(oid(OID_MESSAGE_DIGEST), der_set(octet(md)))]
            if dup_content_type:
                attrs.append(seq(oid(OID_CONTENT_TYPE), der_set(oid(OID_TST_INFO))))
            if not ess_missing:
                entries = ess if ess is not None else [self.ess_entry(signer.cert)]
                attrs.append(seq(oid(OID_SIGNING_CERT_V2), der_set(seq(seq(*entries)))))
            attrs = sorted(attrs) if attrs_sorted else sorted(attrs, reverse=True)
            set_der = tlv(0x31, b"".join(attrs))
            signed_bytes = set_der
            attrs_field = b"\xA0" + set_der[1:]

        sig = raw_sign(signer.key, signed_bytes, sign_hash)
        if tamper_sig:
            sig = sig[:-1] + bytes([sig[-1] ^ 0xFF])

        if sid == "ski":
            ski = signer.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
            sid_der, version = tlv(0x80, ski), 3
        else:
            sid_der = seq(signer.cert.issuer.public_bytes(),
                          integer(sid_serial if sid_serial is not None else signer.cert.serial_number))
            version = 1
        sig_params = NULL if sig_oid.startswith("1.2.840.113549.1.1.") else None
        si = seq(integer(version), sid_der, alg_id(HASH_OID[digest_alg]), attrs_field, alg_id(sig_oid, sig_params), octet(sig),
                 tlv(0xA1, unsigned_attrs) if unsigned_attrs is not None else b"")

        dalgs = digest_algs or [alg_id(HASH_OID[digest_alg])]
        sd = seq(
            integer(3),
            der_set(*dalgs, sort=digest_algs_sorted),
            seq(oid(econtent_type), tlv(0xA0, octet(econtent))),
            tlv(0xA0, b"".join(cert_der(c) for c in certs)) if certs else b"",
            der_set(*([si] * signer_infos)),
        )
        return seq(oid(OID_SIGNED_DATA), tlv(0xA0, sd))

    @staticmethod
    def make_resp(status: int, token: bytes | None = None, strings: list[str] | None = None,
                  fail: list[str] | None = None) -> bytes:
        parts = [integer(status)]
        if strings:
            parts.append(seq(*[utf8(s) for s in strings]))
        if fail:
            parts.append(bit_string_named([FAIL_INFO_BITS[f] for f in fail]))
        return seq(seq(*parts), *([token] if token is not None else []))

    def certs_only_p7(self, certs: list[x509.Certificate]) -> bytes:
        sd = seq(integer(1), der_set(), seq(oid(OID_DATA)), tlv(0xA0, b"".join(cert_der(c) for c in certs)), der_set())
        return seq(oid(OID_SIGNED_DATA), tlv(0xA0, sd))

    # ------------------------------------------------------------------ HTTP routes
    def _build_routes(self) -> None:
        B = self.base
        ok = lambda ctype, body: (lambda *_: (200, {"Content-Type": ctype}, body))  # noqa: E731
        der_ct = "application/pkix-cert"
        ocsp_ct = "application/ocsp-response"
        g, p = self.get_routes, self.post_routes
        g["/int.cer"] = ok(der_ct, cert_der(self.int))
        g["/int.p7c"] = ok("application/pkcs7-mime", self.certs_only_p7([self.int]))
        g["/int-bundle.pem"] = ok("application/x-pem-file",
                                  self.int.public_bytes(serialization.Encoding.PEM) + self.root.public_bytes(serialization.Encoding.PEM))
        g["/int.crl"] = ok("application/pkix-crl", self.crl_good)
        g["/aia-500"] = lambda: (500, {}, b"")
        g["/redir-302"] = lambda: (302, {"Location": f"{B}/int.cer"}, b"")
        g["/crl-redir"] = lambda: (302, {"Location": f"{B}/int.crl"}, b"")

        p["/ocsp-good"] = ok(ocsp_ct, self.make_ocsp("good"))
        p["/ocsp-good-bykey"] = ok(ocsp_ct, self.make_ocsp("good", by_key=True))
        p["/ocsp-delegated"] = ok(ocsp_ct, self.make_ocsp("good", signer=Signer(self.resp, self.resp_key), include=[self.resp]))
        p["/ocsp-delegated-nocheck-missing"] = ok(ocsp_ct, self.make_ocsp(
            "good", signer=Signer(self.resp_nocheck_missing, self.resp_key), include=[self.resp_nocheck_missing]))
        p["/ocsp-rogue"] = ok(ocsp_ct, self.make_ocsp("good", signer=Signer(self.resp_rogue, self.rogue_key), include=[self.resp_rogue]))
        p["/ocsp-revoked"] = ok(ocsp_ct, self.make_ocsp("revoked"))
        p["/ocsp-unknown"] = ok(ocsp_ct, self.make_ocsp("unknown"))
        p["/ocsp-sha1"] = ok(ocsp_ct, self.make_ocsp("good", hash_name="sha1"))
        p["/ocsp-no-next-update"] = ok(ocsp_ct, self.make_ocsp("good", next_update=None))
        p["/ocsp-expired"] = ok(ocsp_ct, self.make_ocsp("good", next_update=self.now - datetime.timedelta(hours=2)))
        p["/ocsp-wrong-serial"] = ok(ocsp_ct, self.make_ocsp("good", serial=0xDEAD))
        p["/ocsp-trylater"] = ok(ocsp_ct, self.make_ocsp(resp_status=3))
        p["/ocsp-garbage"] = ok(ocsp_ct, b"NOT-DER-OCSP")
        p["/ocsp-503"] = lambda _b: (503, {}, b"")
        p["/ocsp-redir"] = lambda _b: (302, {"Location": f"{B}/ocsp-good"}, b"")

        ts_ct = "application/timestamp-reply"

        def tsa(variant: str) -> Callable[[bytes], tuple[int, dict[str, str], bytes]]:
            def handler(body: bytes) -> tuple[int, dict[str, str], bytes]:
                req = a_tsp.TimeStampReq.load(body)
                mi = req["message_imprint"]
                alg = {v: k for k, v in HASH_OID.items()}[mi["hash_algorithm"]["algorithm"].dotted]
                digest = mi["hashed_message"].native
                nonce = req["nonce"].native
                policy = req["req_policy"].dotted if req["req_policy"].native is not None else DEFAULT_POLICY
                tst_kw: dict = dict(imprint_alg=alg, digest=digest, nonce=nonce, policy=policy,
                                    accuracy=seq(integer(1), tlv(0x80, b"\x0a"), tlv(0x81, b"\x05")))
                tok_kw: dict = {}
                status = 0
                if variant == "mods":
                    status = 1
                elif variant == "nonce":
                    tst_kw["nonce"] = (nonce or 0) + 1
                elif variant == "imprint":
                    tst_kw["digest"] = bytes(len(digest))
                elif variant == "policy":
                    tst_kw["policy"] = "1.2.3.4.5"
                elif variant == "tampered":
                    tok_kw["tamper_sig"] = True
                elif variant == "two-signers":
                    tok_kw["signer_infos"] = 2
                elif variant == "alg-confusion":
                    tok_kw["sig_oid"] = SIG_OID[("rsa", "sha256")]
                elif variant == "ess":
                    tok_kw["ess"] = [self.ess_entry(self.tsu.cert, hash_override=b"\x11" * 32)]
                elif variant == "nonce-absent":
                    tst_kw["nonce"] = None
                token = self.make_token(self.make_tst(**tst_kw), **tok_kw)
                resp = self.make_resp(status, token)
                if variant == "indefinite":
                    resp = to_indefinite(resp)
                return 200, {"Content-Type": ts_ct}, resp
            return handler

        for v in ("ok", "mods", "nonce", "imprint", "policy", "tampered", "two-signers", "alg-confusion", "ess",
                  "indefinite", "nonce-absent"):
            p[f"/tsa-{v}"] = tsa(v)
        p["/tsa-reject"] = ok(ts_ct, self.make_resp(2, strings=["unaccepted policy OID"], fail=["unacceptedPolicy"]))
        p["/tsa-reject-multi"] = ok(ts_ct, self.make_resp(2, fail=["badAlg", "badRequest"]))
        p["/tsa-waiting"] = ok(ts_ct, self.make_resp(3, strings=["try later", "queue full"]))
        p["/tsa-granted-no-token"] = ok(ts_ct, self.make_resp(0))
        p["/tsa-500"] = lambda _b: (500, {}, b"")
        p["/tsa-redirect"] = lambda _b: (302, {"Location": f"{B}/tsa-ok"}, b"")
        p["/tsa-oversize"] = ok(ts_ct, b"A" * (2 * 1024 * 1024 + 100))

    # ------------------------------------------------------------------ cases
    def _write(self, case_id: str, data: bytes, suffix: str = ".tst") -> str:
        f = self.dir / f"{case_id}{suffix}"
        f.write_bytes(data)
        return str(f)

    def _build_cases(self) -> list[Case]:
        B = self.base
        C: list[Case] = []
        root, crl = str(self.f_root), str(self.f_crl)
        offline = ["--ca", root, "--offline-crl", crl]
        allow = ["--allow-http", "--allow-private-network"]
        root_subj = self.root_subject

        def V(case_id: str, token: bytes | None, rc: int, cat: str | None = None, step=None, *, extra=None,
              base=None, text: str | None = DATA, nonce: str | None = "12345678", **kw) -> None:
            args = ["verify"]
            if token is not None:
                args += ["--token", self._write(case_id, token)]
            if text is not None:
                args += ["--text", text]
            if nonce is not None:
                args += ["--nonce", nonce]
            args += offline if base is None else base
            args += extra or []
            C.append(Case(case_id, args, rc, cat, step, **kw))

        def S(case_id: str, path: str, rc: int, cat: str | None = None, step=None, *, extra=None, **kw) -> None:
            args = ["stamp", "--text", "stamp-corpus", "--tsa-url", f"{B}{path}", "--out", "{OUT}"] + (extra or [])
            C.append(Case(case_id, args, rc, cat, step, out_file=True, **kw))

        mt, tok = self.make_tst, self.make_token
        std = tok()
        no_int = tok(certs=[self.tsu.cert])
        good_detail = [
            eq("checks.structure.detail", "valid CMS SignedData / TSTInfo"),
            eq("checks.cmsSignature.detail", "CMS signature & ESSCertIDv2 valid"),
            eq("checks.policyAndNonce.detail", f"policy={DEFAULT_POLICY}, nonce=0000000012345678"),
            eq("chainLength", 3), eq("rootSubject", root_subj),
            eq("checks.certChain.detail", f"3-cert chain verified against {root_subj}"),
            eq("serial", "a1b2c3d"), eq("nonce", "12345678"), eq("hashAlgorithm", "SHA-256"),
        ]

        # ---------------- A. positive
        V("A01-ok-offline-crl", std, 0, checks=good_detail + [
            eq("revocation.method", "crl"), eq("revocation.source", "offline-memory"), eq("revocation.fallbackUsed", False)])
        V("A02-ok-ocsp-issuer-signed", std, 0, base=["--ca", root, "--ocsp-url", f"{B}/ocsp-good"],
          checks=[eq("revocation.method", "ocsp"), eq("revocation.source", f"{B}/ocsp-good")])
        V("A03-ok-ocsp-by-key", std, 0, base=["--ca", root, "--ocsp-url", f"{B}/ocsp-good-bykey"], checks=[eq("revocation.method", "ocsp")])
        V("A04-ok-ocsp-delegated", std, 0, base=["--ca", root, "--ocsp-url", f"{B}/ocsp-delegated"], checks=[eq("revocation.method", "ocsp")])
        V("A05-ok-ski-sid", tok(sid="ski"), 0)
        V("A06-ok-rsa2048", tok(signer=self.tsu_rsa), 0)
        V("A07-ok-rsa4096-sha512", tok(signer=self.tsu_rsa4096, digest_alg="sha512"), 0)
        V("A08-ok-rsa8192", tok(signer=self.tsu_rsa8192), 0)
        V("A09-ok-rsaEncryption-oid", tok(signer=self.tsu_rsa, sig_oid=RSA_ENCRYPTION), 0)
        V("A10-ok-p384-sha384", tok(signer=self.tsu_p384, digest_alg="sha384"), 0)
        V("A11-ok-p521-sha512", tok(signer=self.tsu_p521, digest_alg="sha512"), 0)
        V("A12-ok-sha512-imprint", tok(mt(imprint_alg="sha512")), 0, checks=[eq("hashAlgorithm", "SHA-512")])
        V("A13-ok-digest-input", std, 0, text=None, extra=["--digest", hashlib.sha256(DATA.encode()).hexdigest()])
        V("A14-ok-timestampresp-input", self.make_resp(0, std), 0)
        V("A15-ok-nonce-leading-zero", tok(mt(nonce=0x0041424344454647)), 0, nonce="0041424344454647",
          checks=[eq("nonce", "41424344454647"), eq("checks.policyAndNonce.detail", f"policy={DEFAULT_POLICY}, nonce=0041424344454647")])
        V("A16-ok-no-nonce", tok(mt(nonce=None)), 0, nonce=None,
          checks=[eq("nonce", None), eq("checks.policyAndNonce.detail", f"policy={DEFAULT_POLICY}, nonce=none (unchecked)")])
        V("A17-ok-nonce-unchecked", std, 0, nonce=None,
          checks=[eq("checks.policyAndNonce.detail", f"policy={DEFAULT_POLICY}, nonce=present (unchecked)")])
        V("A18-ok-nonce-0x-prefix", std, 0, nonce="0x12345678")
        V("A19-ok-offline-mode", std, 0, extra=["--offline"])
        V("A20-ok-pem-inputs", std, 0, base=["--ca", str(self.f_root_pem), "--offline-crl", str(self.f_crl_pem)])
        V("A21-ok-aia-fetch-der", no_int, 0, base=["--ca", root, "--ocsp-url", f"{B}/ocsp-good"] + allow,
          checks=[eq("chainLength", 3), warning_has(f"Fetched missing intermediate CA via AIA caIssuers ({B}/int.cer)")],
          hits={"/int.cer": ("gt", 0)})
        V("A22-ok-aia-fetch-p7c", tok(signer=self.tsu_p7c, certs=[self.tsu_p7c.cert]), 0,
          base=["--ca", root, "--ocsp-url", f"{B}/ocsp-good"] + allow, checks=[eq("chainLength", 3)])
        V("A23-ok-aia-fetch-pem-bundle", tok(signer=self.tsu_pem, certs=[self.tsu_pem.cert]), 0,
          base=["--ca", root, "--ocsp-url", f"{B}/ocsp-good"] + allow, checks=[eq("chainLength", 3)])
        V("A24-ok-decoy-expired-intermediate", tok(certs=[self.tsu.cert, self.int_decoy, self.int]), 0, checks=[eq("chainLength", 3)])
        V("A25-ok-crl-idp-only-user", std, 0, base=["--ca", root, "--offline-crl", self._write("A25", self.make_crl(exts=[(
            x509.IssuingDistributionPoint(full_name=None, relative_name=None, only_contains_user_certs=True,
                                          only_contains_ca_certs=False, only_some_reasons=None, indirect_crl=False,
                                          only_contains_attribute_certs=False), True)]), ".crl")])
        V("A26-ok-ocsp-503-fallback-crl", std, 0, base=["--ca", root, "--ocsp-url", f"{B}/ocsp-503", "--crl-url", f"{B}/int.crl"],
          checks=[eq("revocation.method", "crl"), eq("revocation.fallbackUsed", True), eq("revocation.source", f"{B}/int.crl"),
                  warning_has(f"fell back to CRL {B}/int.crl"),
                  eq("checks.revocation.detail", f"CRL good ({B}/int.crl, nextUpdate={(self.now + datetime.timedelta(days=7)).strftime('%Y-%m-%dT%H:%M:%SZ')})")])
        V("A27-ok-ocsp-redirect-fallback-crl", std, 0, base=["--ca", root, "--ocsp-url", f"{B}/ocsp-redir", "--crl-url", f"{B}/int.crl"],
          checks=[eq("revocation.fallbackUsed", True)])
        V("A28-ok-ess-issuer-serial", tok(ess=[self.ess_entry(self.tsu.cert, issuer_serial=True)]), 0)
        V("A29-ok-ess-sha512-explicit", tok(ess=[self.ess_entry(self.tsu.cert, hash_name="sha512")]), 0)
        V("A30-ok-ess-chain-entries", tok(ess=[self.ess_entry(self.tsu.cert), self.ess_entry(self.int)]), 0)
        V("A31-ok-signing-time-attr-absent-ordering-false", tok(mt(ordering=tlv(0x01, b"\x00"))), 0)
        V("A32-ok-unsigned-attr", tok(unsigned_attrs=seq(oid("1.2.3.4"), der_set(seq(seq(NULL))))), 0)

        # ---------------- B. network policy
        V("B01-aia-blocked-http", no_int, 2, "verification", "certChain", base=["--ca", root, "--ocsp-url", f"{B}/ocsp-good"],
          checks=[warning_has(f"Skipped AIA caIssuers URL {B}/int.cer: plain HTTP not allowed")], hits={"/int.cer": ("eq", 0)})
        V("B02-aia-blocked-private", no_int, 2, "verification", "certChain",
          base=["--ca", root, "--ocsp-url", f"{B}/ocsp-good", "--allow-http"],
          checks=[warning_has(f"Skipped AIA caIssuers URL {B}/int.cer: non-public address 127.0.0.1")], hits={"/int.cer": ("eq", 0)})
        V("B03-aia-transport-500", tok(signer=self.tsu_badaia, certs=[self.tsu_badaia.cert]), 1, "transport", "certChain",
          base=["--ca", root, "--ocsp-url", f"{B}/ocsp-good"] + allow)
        V("B04-aia-disabled-offline-crl", no_int, 2, "verification", "certChain", extra=allow, hits={"/int.cer": ("eq", 0)})
        V("B05-aia-oversize", tok(signer=self.tsu_oversize, certs=[self.tsu_oversize.cert]), 1, "transport", "certChain",
          base=["--ca", root, "--ocsp-url", f"{B}/ocsp-good"] + allow)
        V("B06-aia-redirect", tok(signer=self.tsu_redir, certs=[self.tsu_redir.cert]), 1, "transport", "certChain",
          base=["--ca", root, "--ocsp-url", f"{B}/ocsp-good"] + allow)
        V("B07-cdp-file-scheme", tok(signer=self.tsu_filecdp), (1, 2), None, "revocation", base=["--ca", root] + allow,
          checks=[warning_has("Skipped CRL distribution point URL file:///etc/passwd: unsupported URL scheme")], live=True)
        V("B08-aia-ocsp-private-skipped", std, (1, 2), None, "revocation", base=["--ca", root, "--allow-http"],
          checks=[warning_has(f"Skipped AIA OCSP URL {B}/ocsp-good: non-public address 127.0.0.1")],
          hits={"/ocsp-good": ("eq", 0), "/int.crl": ("eq", 0)}, live=True)
        V("B09-aia-blocked-every-private-range", tok(signer=self.tsu_privaia, certs=[self.tsu_privaia.cert]), 2, "verification", "certChain",
          base=["--ca", root, "--ocsp-url", f"{B}/ocsp-good", "--allow-http"],
          checks=[warning_has(f"Skipped AIA caIssuers URL {u}: non-public address {ip}") for u, ip in self.private_aia])

        # ---------------- C. strict DER / structure
        V("C01-der-indefinite-length", to_indefinite(std), 2, "verification", "structure")
        V("C02-der-nonminimal-length", to_nonminimal_length(std), 2, "verification", "structure")
        V("C03-der-trailing-bytes", std + b"\x00", 2, "verification", "structure")
        V("C04-der-trailing-bytes-tsresp", self.make_resp(0, std) + b"\x00\x01", 2, "verification", "structure")
        good_tst = mt()
        V("C05-der-tstinfo-trailing", tok(good_tst, econtent=good_tst + NULL), 2, "verification", "structure")
        V("C06-der-boolean-0x01", tok(mt(ordering=tlv(0x01, b"\x01"))), 2, "verification", "structure")
        V("C07-der-integer-nonminimal", tok(mt(serial_der=tlv(0x02, b"\x00\x7f"))), 2, "verification", "structure")
        deep = NULL
        for _ in range(40):
            deep = seq(deep)
        V("C08-der-deep-nesting-40", tok(unsigned_attrs=seq(oid("1.2.3.4"), der_set(deep))), 2, "verification", "structure")
        deep = NULL
        for _ in range(1500):
            deep = seq(deep)
        V("C09-der-deep-nesting-1500", seq(oid(OID_SIGNED_DATA), tlv(0xA0, deep)), 2, "verification", "structure")
        V("C10-der-signedattrs-unsorted", tok(attrs_sorted=False), 2, "verification", "structure")
        V("C11-der-set-unsorted", tok(digest_algs=[alg_id(HASH_OID["sha512"]), alg_id(HASH_OID["sha256"])], digest_algs_sorted=False),
          2, "verification", "structure")
        V("C12-gentime-trailing-zero", tok(mt(gen_time=self.now.strftime("%Y%m%d%H%M%S") + ".400Z")), 2, "verification", "structure")
        V("C13-gentime-no-z", tok(mt(gen_time=self.now.strftime("%Y%m%d%H%M%S"))), 2, "verification", "structure")
        V("C13b-gentime-trailing-newline", tok(mt(gen_time=self.now.strftime("%Y%m%d%H%M%S") + "Z\n")), 2, "verification", "structure")
        V("C14-tstinfo-version-2", tok(mt(version=2)), 2, "verification", "structure")
        V("C15-two-signerinfos", tok(signer_infos=2), 2, "verification", "structure")
        V("C16-garbage", b"not a der token at all", 2, "verification", "structure")
        V("C17-rejection-resp-as-token", self.make_resp(2, strings=["nope"]), 2, "verification", "structure")
        V("C18-econtent-type-id-data", tok(econtent_type=OID_DATA), 2, "verification", "structure")
        constructed_octet = seq(oid(OID_SIGNED_DATA), tlv(0xA0, seq(
            integer(3), der_set(alg_id(HASH_OID["sha256"])),
            seq(oid(OID_TST_INFO), tlv(0xA0, tlv(0x24, octet(good_tst)))), der_set())))
        V("C19-der-constructed-octet", constructed_octet, 2, "verification", "structure")

        # ---------------- D. CMS signature
        V("D01-cms-signature-tampered", tok(tamper_sig=True), 2, "verification", "cmsSignature")
        V("D02-alg-confusion-rsaEncryption-ec-key", tok(sig_oid=RSA_ENCRYPTION), 2, "verification", "cmsSignature")
        V("D03-alg-confusion-sha256rsa-ec-key", tok(sig_oid=SIG_OID[("rsa", "sha256")]), 2, "verification", "cmsSignature")
        V("D04-alg-confusion-ecdsa-rsa-key", tok(signer=self.tsu_rsa, sig_oid=SIG_OID[("ec", "sha256")]), 2, "verification", "cmsSignature")
        V("D05-digest-sigalg-mismatch", tok(sig_oid=SIG_OID[("ec", "sha384")]), 2, "verification", "cmsSignature")
        V("D06-weak-sha1-cms", tok(digest_alg="sha1"), 2, "verification", "cmsSignature")
        V("D07-weak-md5-cms", tok(signer=self.tsu_rsa, digest_alg="md5"), 2, "verification", "cmsSignature")
        V("D08-ess-hash-wrong", tok(ess=[self.ess_entry(self.tsu.cert, hash_override=b"\x11" * 32)]), 2, "verification", "cmsSignature")
        V("D09-ess-issuer-serial-wrong", tok(ess=[self.ess_entry(self.tsu.cert, issuer_serial=(self.root_name.public_bytes(), 999999))]),
          2, "verification", "cmsSignature")
        V("D10-ess-sha1-oid-sha256-bytes", tok(ess=[self.ess_entry(self.tsu.cert, hash_name="sha1",
                                                                   hash_override=hashlib.sha256(cert_der(self.tsu.cert)).digest())]),
          2, "verification", "cmsSignature")
        V("D11-ess-missing", tok(ess_missing=True), 2, "verification", "cmsSignature")
        V("D12-ess-second-entry-unmatched", tok(ess=[self.ess_entry(self.tsu.cert), self.ess_entry(self.tsu.cert, hash_override=b"\x22" * 32)]),
          2, "verification", "cmsSignature")
        V("D13-ess-first-wrong-second-right", tok(ess=[self.ess_entry(self.tsu.cert, hash_override=b"\x22" * 32), self.ess_entry(self.tsu.cert)]),
          2, "verification", "cmsSignature")
        V("D14-sid-vs-ess-twin-cert", tok(certs=[self.tsu.cert, self.tsu_twin.cert, self.int], ess=[self.ess_entry(self.tsu_twin.cert)]),
          2, "verification", "cmsSignature")
        V("D15-content-type-duplicated", tok(dup_content_type=True), 2, "verification", "cmsSignature")
        V("D16-content-type-two-values", tok(content_type_values=[oid(OID_TST_INFO), oid(OID_DATA)]), 2, "verification", "cmsSignature")
        V("D17-message-digest-wrong", tok(md_override=b"\x00" * 32), 2, "verification", "cmsSignature")
        V("D18-no-signed-attrs", tok(no_signed_attrs=True), 2, "verification", "cmsSignature")
        V("D19-no-certificates", tok(certs=[]), 2, "verification", "cmsSignature")
        V("D20-sid-serial-not-found", tok(sid_serial=0x7777), 2, "verification", "cmsSignature")

        # ---------------- E. imprint / policy / nonce
        V("E01-tampered-data", std, 2, "verification", "messageImprint", text=DATA + "-TAMPERED")
        V("E02-digest-wrong-length", std, 2, "verification", "messageImprint", text=None, extra=["--digest", "00" * 16])
        V("E03-wrong-nonce", std, 2, "verification", "policyAndNonce", nonce="deadbeefcafebabe")
        V("E04-negative-nonce-token", tok(mt(nonce=-1)), 2, "verification", "policyAndNonce", nonce="ff", checks=[eq("nonce", "-1")])
        V("E05-empty-nonce", std, 1, "usage", ("input", "cli"), nonce="")
        V("E06-invalid-nonce", std, 1, "usage", ("input", "cli"), nonce="xyz")
        V("E06b-nonce-trailing-newline", std, 1, "usage", ("input", "cli"), nonce="12345678\n")
        V("E07-wrong-policy", std, 2, "verification", "policyAndNonce", extra=["--policy", "1.2.3.4.5"])

        # ---------------- F. TSU profile
        for cid, s in [("F01-eku-not-critical", self.tsu_eku_noncrit), ("F02-eku-extra", self.tsu_eku_extra),
                       ("F03-no-eku", self.tsu_no_eku), ("F04-tsu-ca-true", self.tsu_ca_true),
                       ("F05-ku-keycertsign-only", self.tsu_ku_certsign)]:
            V(cid, tok(signer=s), 2, "verification", "tsuProfile")
        V("F06-gentime-before-tsu-validity", tok(mt(gen_time=gen_time_str(self.tsu_nb - datetime.timedelta(days=2)))),
          2, "verification", "tsuProfile")

        # ---------------- G. chain
        V("G01-untrusted-root", std, 2, "verification", "certChain", base=["--ca", str(self.f_other_root), "--offline-crl", crl])
        V("G02-intermediate-not-ca", tok(signer=self.tsu_nobc, certs=[self.tsu_nobc.cert, self.int_nobc]), 2, "verification", "certChain")
        V("G03-intermediate-no-keycertsign", tok(signer=self.tsu_noks, certs=[self.tsu_noks.cert, self.int_noks]), 2, "verification", "certChain")
        V("G04-pathlen-exceeded", tok(signer=self.tsu_pl, certs=[self.tsu_pl.cert, self.pl_int]), 2, "verification", "certChain",
          base=["--ca", str(self.f_pl_root), "--offline-crl", crl])
        V("G05-name-encoding-mismatch", tok(signer=self.tsu_utf8_issuer, certs=[self.tsu_utf8_issuer.cert, self.int_printable]),
          2, "verification", "certChain")
        V("G06-tsu-cert-sha1-signed", tok(signer=self.tsu_sha1), 2, "verification", "certChain")
        V("G07-only-expired-intermediate", tok(certs=[self.tsu.cert, self.int_decoy]), 2, "verification", "certChain")

        # ---------------- H. revocation
        def crl_case(cid: str, crl_bytes: bytes) -> None:
            V(cid, std, 2, "verification", "revocation", base=["--ca", root, "--offline-crl", self._write(cid, crl_bytes, ".crl")])

        crl_case("H01-crl-revoked", self.make_crl(revoked=[self.tsu.cert.serial_number]))
        crl_case("H02-crl-expired", self.make_crl(this_update=self.now - datetime.timedelta(days=10),
                                                  next_update=self.now - datetime.timedelta(days=1)))
        crl_case("H03-crl-sha1-signed", self.make_crl(hash_name="sha1"))
        crl_case("H04-crl-delta", self.make_crl(exts=[(x509.DeltaCRLIndicator(1), True)]))
        crl_case("H05-crl-idp-only-ca", self.make_crl(exts=[(x509.IssuingDistributionPoint(
            full_name=None, relative_name=None, only_contains_user_certs=False, only_contains_ca_certs=True,
            only_some_reasons=None, indirect_crl=False, only_contains_attribute_certs=False), True)]))
        crl_case("H06-crl-wrong-issuer", self.make_crl(key=self.root_key, issuer=self.root_name))
        crl_case("H07-crl-bad-signature", self.make_crl(key=self.rogue_key))
        crl_case("H08-crl-no-next-update", self.make_crl_without_next_update())
        crl_case("H09-crl-garbage", b"\x30\x03\x02\x01\x00")
        for cid, path in [("H10-ocsp-revoked", "/ocsp-revoked"), ("H11-ocsp-unknown", "/ocsp-unknown"),
                          ("H12-ocsp-garbage-no-fallback", "/ocsp-garbage"), ("H13-ocsp-trylater-no-fallback", "/ocsp-trylater"),
                          ("H14-ocsp-delegated-nocheck-missing", "/ocsp-delegated-nocheck-missing"),
                          ("H15-ocsp-sha1-signed", "/ocsp-sha1"), ("H16-ocsp-no-next-update", "/ocsp-no-next-update"),
                          ("H17-ocsp-expired", "/ocsp-expired"), ("H18-ocsp-wrong-serial", "/ocsp-wrong-serial"),
                          ("H19-ocsp-rogue-responder", "/ocsp-rogue")]:
            V(cid, std, 2, "verification", "revocation", base=["--ca", root, "--ocsp-url", f"{B}{path}", "--crl-url", f"{B}/int.crl"],
              hits={"/int.crl": ("eq", 0)})
        V("H20-ocsp-and-crl-down", std, 1, "transport", "revocation",
          base=["--ca", root, "--ocsp-url", f"{B}/ocsp-503", "--crl-url", f"{B}/missing.crl"])
        V("H21-crl-redirect", std, 1, "transport", "revocation",
          base=["--ca", root, "--ocsp-url", f"{B}/ocsp-503", "--crl-url", f"{B}/crl-redir"])

        # ---------------- I. usage / io
        V("I01-no-input", std, 1, "usage", ("input", "cli"), text=None)
        V("I02-two-inputs", std, 1, "usage", ("input", "cli"), extra=["--digest", "00" * 32])
        V("I03-offline-without-ca", std, 1, "usage", "input", base=["--offline-crl", crl, "--offline"])
        V("I04-offline-without-crl", std, 1, "usage", "input", base=["--ca", root, "--offline"])
        V("I05-ocsp-url-bad-scheme", std, 1, "usage", "input", base=["--ca", root, "--ocsp-url", "file:///etc/passwd"])
        V("I06-unknown-flag", std, 1, "usage", "cli", extra=["--bogus-flag"])
        V("I07-missing-token-file", None, 1, "io", "input", extra=["--token", str(self.dir / "no-such-token.tst")])
        V("I08-missing-data-file", std, 1, "io", "input", text=None, extra=["--file", str(self.dir / "no-such-file.bin")])
        V("I09-bad-digest-hex", std, 1, "usage", ("cli", "input"), text=None, extra=["--digest", "zz"])
        V("I10-missing-token-flag", None, 1, "usage", ("cli", "input"))
        V("I11-bad-ca-bytes", std, 1, "usage", "trustAnchor", base=["--ca", self._write("I11", b"garbage", ".cer"), "--offline-crl", crl])

        # ---------------- J. stamp against local TSA endpoints
        accuracy = "1s 10ms 5us"
        S("J01-stamp-ok", "/tsa-ok", 0, checks=[eq("status", "granted"), eq("serial", "a1b2c3d"), eq("accuracy", accuracy),
                                                 eq("policy", DEFAULT_POLICY), eq("hashAlgorithm", "SHA-256"),
                                                 eq("imprint", hashlib.sha256(b"stamp-corpus").hexdigest())])
        S("J02-stamp-granted-with-mods", "/tsa-mods", 0, checks=[eq("status", "grantedWithMods")])
        S("J03-stamp-rejection", "/tsa-reject", 2, "verification", "response", compare_message=True, checks=[
            eq("status", "rejection"),
            message_eq("TSA rejected request: status=rejection, failInfo=unacceptedPolicy, statusString=unaccepted policy OID")])
        S("J04-stamp-rejection-multi", "/tsa-reject-multi", 2, "verification", "response", compare_message=True, checks=[
            message_eq("TSA rejected request: status=rejection, failInfo=badAlg,badRequest, statusString=none")])
        S("J05-stamp-waiting", "/tsa-waiting", 2, "verification", "response", compare_message=True, checks=[
            eq("status", "waiting"), message_eq("TSA rejected request: status=waiting, failInfo=none, statusString=try later; queue full")])
        S("J06-stamp-granted-no-token", "/tsa-granted-no-token", 2, "verification", "response")
        S("J07-stamp-tampered-cms", "/tsa-tampered", 2, "verification", "response")
        S("J08-stamp-nonce-mismatch", "/tsa-nonce", 2, "verification", "response")
        S("J09-stamp-nonce-absent", "/tsa-nonce-absent", 2, "verification", "response")
        S("J10-stamp-imprint-mismatch", "/tsa-imprint", 2, "verification", "response")
        S("J11-stamp-policy-mismatch", "/tsa-policy", 2, "verification", "response")
        S("J12-stamp-non-der-response", "/tsa-indefinite", 2, "verification", "response")
        S("J13-stamp-two-signers", "/tsa-two-signers", 2, "verification", "response")
        S("J14-stamp-alg-confusion", "/tsa-alg-confusion", 2, "verification", "response")
        S("J15-stamp-ess-wrong", "/tsa-ess", 2, "verification", "response")
        S("J16-stamp-redirect", "/tsa-redirect", 1, "transport", "http")
        S("J17-stamp-oversize", "/tsa-oversize", 1, "transport", "http")
        S("J18-stamp-chunked-oversize", "/tsa-chunked-oversize", 1, "transport", "http")
        S("J19-stamp-http-500", "/tsa-500", 1, "transport", "http")
        digest_hex = hashlib.sha384(b"precomputed").hexdigest()
        C.append(Case("J20-stamp-digest-input", ["stamp", "--digest", digest_hex, "--hash", "sha384", "--tsa-url", f"{B}/tsa-ok",
                                                 "--out", "{OUT}"], 0, out_file=True,
                      checks=[eq("imprint", digest_hex), eq("hashAlgorithm", "SHA-384")]))
        C.append(Case("J21-stamp-digest-wrong-length", ["stamp", "--digest", "00" * 31, "--tsa-url", f"{B}/tsa-ok", "--out", "{OUT}"],
                      1, "usage", "input", out_file=True))
        C.append(Case("J22-stamp-bad-url-scheme", ["stamp", "--text", "x", "--tsa-url", "file:///etc/passwd", "--out", "{OUT}"],
                      1, "usage", "input", out_file=True))
        C.append(Case("J23-stamp-sha512-file", ["stamp", "--file", self._write("J23", b"\x00\x01binary\xff", ".bin"), "--hash", "sha512",
                                                "--tsa-url", f"{B}/tsa-ok", "--out", "{OUT}"], 0, out_file=True,
                      checks=[eq("hashAlgorithm", "SHA-512"), eq("imprint", hashlib.sha512(b"\x00\x01binary\xff").hexdigest())]))
        C.append(Case("J24-stamp-no-input", ["stamp", "--tsa-url", f"{B}/tsa-ok", "--out", "{OUT}"], 1, "usage", ("input", "cli"),
                      out_file=True))
        C.append(Case("J25-stamp-bad-hash", ["stamp", "--text", "x", "--hash", "md5", "--tsa-url", f"{B}/tsa-ok", "--out", "{OUT}"],
                      1, "usage", ("input", "cli"), out_file=True))
        return C
