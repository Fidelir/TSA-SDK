//! Minimal X.509 certificate model and signature primitives (RSA PKCS#1 v1.5, ECDSA P-256/384/521).

use rsa::{BigUint, Pkcs1v15Sign, RsaPublicKey};
use signature::hazmat::PrehashVerifier;

use crate::asn1::*;
use crate::config::*;

#[derive(Clone)]
pub(crate) enum PubKey {
    Rsa(RsaPublicKey),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::ecdsa::VerifyingKey),
    EcOther(String),
    Unsupported(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SigAlg {
    pub family: &'static str,
    pub hash: Option<Hash>,
}

pub(crate) fn sig_alg_by_oid(oid: &str) -> Option<SigAlg> {
    let (family, hash) = match oid {
        OID_RSA_ENCRYPTION => ("rsa", None),
        OID_RSA_SHA256 => ("rsa", Some(Hash::Sha256)),
        OID_RSA_SHA384 => ("rsa", Some(Hash::Sha384)),
        OID_RSA_SHA512 => ("rsa", Some(Hash::Sha512)),
        OID_ECDSA_SHA256 => ("ec", Some(Hash::Sha256)),
        OID_ECDSA_SHA384 => ("ec", Some(Hash::Sha384)),
        OID_ECDSA_SHA512 => ("ec", Some(Hash::Sha512)),
        _ => return None,
    };
    Some(SigAlg { family, hash })
}

/// Hash-bound SHA-256/384/512 RSA or ECDSA signature algorithm.
pub(crate) fn bound_sig_alg(oid: &str) -> Option<(&'static str, Hash)> {
    let a = sig_alg_by_oid(oid)?;
    Some((a.family, a.hash?))
}

fn ec_prehash(digest: &[u8], field_bytes: usize) -> Vec<u8> {
    if digest.len() >= field_bytes {
        return digest.to_vec();
    }
    let mut v = vec![0u8; field_bytes - digest.len()];
    v.extend_from_slice(digest);
    v
}

/// Verifies `sig` over `data` with the given key family and hash.
pub(crate) fn verify_raw(key: &PubKey, family: &str, h: Hash, data: &[u8], sig: &[u8]) -> bool {
    let digest = h.digest(data);
    match key {
        PubKey::Rsa(k) if family == "rsa" => {
            let scheme = match h {
                Hash::Sha256 => Pkcs1v15Sign::new::<sha2::Sha256>(),
                Hash::Sha384 => Pkcs1v15Sign::new::<sha2::Sha384>(),
                Hash::Sha512 => Pkcs1v15Sign::new::<sha2::Sha512>(),
            };
            k.verify(scheme, &digest, sig).is_ok()
        }
        PubKey::P256(k) if family == "ec" => p256::ecdsa::DerSignature::try_from(sig)
            .ok()
            .and_then(|s| p256::ecdsa::Signature::try_from(s).ok())
            .is_some_and(|s| k.verify_prehash(&ec_prehash(&digest, 32), &s).is_ok()),
        PubKey::P384(k) if family == "ec" => p384::ecdsa::DerSignature::try_from(sig)
            .ok()
            .and_then(|s| p384::ecdsa::Signature::try_from(s).ok())
            .is_some_and(|s| k.verify_prehash(&ec_prehash(&digest, 48), &s).is_ok()),
        PubKey::P521(k) if family == "ec" => {
            p521::ecdsa::Signature::from_der(sig).is_ok_and(|s| k.verify_prehash(&ec_prehash(&digest, 66), &s).is_ok())
        }
        _ => false,
    }
}

#[derive(Clone)]
pub(crate) struct Ext {
    pub oid: String,
    pub critical: bool,
    pub value: Vec<u8>,
}

#[derive(Clone)]
pub(crate) struct Cert {
    pub raw: Vec<u8>,
    pub tbs: Vec<u8>,
    pub serial: Vec<u8>,
    pub sig_alg: String,
    pub signature: Vec<u8>,
    pub issuer: Vec<u8>,
    pub subject: Vec<u8>,
    pub spki: Vec<u8>,
    pub spki_bits: Vec<u8>,
    pub key: PubKey,
    pub not_before: Time,
    pub not_after: Time,
    pub exts: Vec<Ext>,
    pub basic_constraints: Option<(bool, Option<u64>)>,
    pub key_usage: Option<Vec<u8>>,
    pub eku: Option<Vec<String>>,
    pub ski: Option<Vec<u8>>,
    pub aia_ocsp: Vec<String>,
    pub aia_ca_issuers: Vec<String>,
    pub crl_dps: Vec<String>,
}

pub(crate) const KU_DIGITAL_SIGNATURE: usize = 0;
pub(crate) const KU_CONTENT_COMMITMENT: usize = 1;
pub(crate) const KU_KEY_CERT_SIGN: usize = 5;
pub(crate) const KU_CRL_SIGN: usize = 6;

fn parse_key(alg: &[Node], bits: &[u8]) -> Result<PubKey, VErr> {
    let oid = alg[0].oid("SubjectPublicKeyInfo.algorithm")?;
    if oid == OID_RSA_ENCRYPTION {
        let k = read_one(bits, "RSAPublicKey")?.seq("RSAPublicKey")?;
        if k.len() != 2 {
            return Err(verr!("RSAPublicKey: malformed"));
        }
        let n = BigUint::from_bytes_be(k[0].int("RSAPublicKey.modulus")?);
        let e = BigUint::from_bytes_be(k[1].int("RSAPublicKey.publicExponent")?);
        return Ok(match RsaPublicKey::new_with_max_size(n, e, 16384) {
            Ok(k) => PubKey::Rsa(k),
            Err(e) => PubKey::Unsupported(format!("invalid RSA key: {e}")),
        });
    }
    if oid == OID_EC_PUBLIC_KEY {
        let curve = alg
            .get(1)
            .map(|p| p.oid("ECParameters"))
            .transpose()?
            .unwrap_or_default();
        let bad = |c: &str| verr!("invalid EC public key for curve {c}");
        return Ok(match curve.as_str() {
            OID_P256 => PubKey::P256(p256::ecdsa::VerifyingKey::from_sec1_bytes(bits).map_err(|_| bad("P-256"))?),
            OID_P384 => PubKey::P384(p384::ecdsa::VerifyingKey::from_sec1_bytes(bits).map_err(|_| bad("P-384"))?),
            OID_P521 => PubKey::P521(p521::ecdsa::VerifyingKey::from_sec1_bytes(bits).map_err(|_| bad("P-521"))?),
            other => PubKey::EcOther(other.to_string()),
        });
    }
    Ok(PubKey::Unsupported(oid))
}

fn general_name_uris(seq: &[Node]) -> Vec<String> {
    seq.iter()
        .filter(|g| g.is_ctx(6) && !g.constructed)
        .map(|g| String::from_utf8_lossy(g.body).into_owned())
        .collect()
}

impl Cert {
    pub fn parse(der: &[u8]) -> Result<Cert, VErr> {
        let top = read_one(der, "Certificate")?.seq("Certificate")?;
        if top.len() != 3 {
            return Err(verr!("Certificate: malformed"));
        }
        let tbs = top[0].seq("TBSCertificate")?;
        let mut i = 0;
        if tbs.first().is_some_and(|n| n.is_ctx(0)) {
            i += 1;
        }
        if tbs.len() < i + 6 {
            return Err(verr!("TBSCertificate: missing fields"));
        }
        let serial = tbs[i].int("serialNumber")?.to_vec();
        let validity = tbs[i + 3].seq("Validity")?;
        if validity.len() != 2 {
            return Err(verr!("Validity: malformed"));
        }
        tbs[i + 2].seq("issuer")?;
        tbs[i + 4].seq("subject")?;
        let spki = tbs[i + 5].seq("SubjectPublicKeyInfo")?;
        if spki.len() != 2 {
            return Err(verr!("SubjectPublicKeyInfo: malformed"));
        }
        let alg = spki[0].seq("SubjectPublicKeyInfo.algorithm")?;
        if alg.is_empty() {
            return Err(verr!("SubjectPublicKeyInfo.algorithm: malformed"));
        }
        let spki_bits = spki[1].bits("subjectPublicKey")?.to_vec();
        let mut c = Cert {
            raw: der.to_vec(),
            tbs: top[0].full.to_vec(),
            serial,
            sig_alg: top[1].alg_oid("Certificate.signatureAlgorithm")?,
            signature: top[2].bits("Certificate.signature")?.to_vec(),
            issuer: tbs[i + 2].full.to_vec(),
            subject: tbs[i + 4].full.to_vec(),
            spki: tbs[i + 5].full.to_vec(),
            key: parse_key(&alg, &spki_bits)?,
            spki_bits,
            not_before: parse_time(&validity[0], "notBefore")?,
            not_after: parse_time(&validity[1], "notAfter")?,
            exts: Vec::new(),
            basic_constraints: None,
            key_usage: None,
            eku: None,
            ski: None,
            aia_ocsp: Vec::new(),
            aia_ca_issuers: Vec::new(),
            crl_dps: Vec::new(),
        };
        for n in &tbs[i + 6..] {
            if n.is_ctx(3) {
                for e in n.explicit("extensions")?.seq("Extensions")? {
                    let f = e.seq("Extension")?;
                    if f.len() < 2 || f.len() > 3 {
                        return Err(verr!("Extension: malformed"));
                    }
                    let oid = f[0].oid("Extension.extnID")?;
                    let critical = if f.len() == 3 {
                        f[1].boolean("Extension.critical")?
                    } else {
                        false
                    };
                    let value = f[f.len() - 1].octets("Extension.extnValue")?.to_vec();
                    if c.exts.iter().any(|x| x.oid == oid) {
                        return Err(verr!("certificate contains duplicate extension {oid}"));
                    }
                    c.exts.push(Ext { oid, critical, value });
                }
            } else if !n.is_ctx(1) && !n.is_ctx(2) {
                return Err(verr!("TBSCertificate: unexpected field"));
            }
        }
        c.decode_extensions()?;
        Ok(c)
    }

    fn decode_extensions(&mut self) -> Result<(), VErr> {
        for e in &self.exts {
            let v = read_one(&e.value, &e.oid)?;
            match e.oid.as_str() {
                OID_EXT_BASIC_CONSTRAINTS => {
                    let k = v.seq("BasicConstraints")?;
                    let mut ca = false;
                    let mut path = None;
                    for n in &k {
                        if n.is_univ(T_BOOLEAN) {
                            ca = n.boolean("BasicConstraints.cA")?;
                        } else if n.is_univ(T_INTEGER) {
                            let (neg, mag) = int_canon(n.body);
                            if neg || mag.len() > 4 {
                                return Err(verr!("BasicConstraints: invalid pathLenConstraint"));
                            }
                            path = Some(mag.iter().fold(0u64, |a, &x| (a << 8) | x as u64));
                        } else {
                            return Err(verr!("BasicConstraints: malformed"));
                        }
                    }
                    self.basic_constraints = Some((ca, path));
                }
                OID_EXT_KEY_USAGE => {
                    if !v.is_univ(T_BIT_STRING) || v.constructed || v.body.is_empty() {
                        return Err(verr!("KeyUsage: malformed"));
                    }
                    self.key_usage = Some(v.body[1..].to_vec());
                }
                OID_EXT_EKU => {
                    let k = v.seq("ExtendedKeyUsage")?;
                    self.eku = Some(k.iter().map(|n| n.oid("KeyPurposeId")).collect::<Result<_, _>>()?);
                }
                OID_EXT_SKI => self.ski = Some(v.octets("SubjectKeyIdentifier")?.to_vec()),
                OID_EXT_AIA => {
                    for ad in v.seq("AuthorityInfoAccess")? {
                        let k = ad.seq("AccessDescription")?;
                        if k.len() != 2 {
                            return Err(verr!("AccessDescription: malformed"));
                        }
                        let uris = general_name_uris(&k[1..]);
                        match k[0].oid("accessMethod")?.as_str() {
                            OID_AD_OCSP => self.aia_ocsp.extend(uris),
                            OID_AD_CA_ISSUERS => self.aia_ca_issuers.extend(uris),
                            _ => {}
                        }
                    }
                }
                OID_EXT_CDP => {
                    for dp in v.seq("CRLDistributionPoints")? {
                        for f in dp.seq("DistributionPoint")? {
                            if f.is_ctx(0) {
                                for name in f.children("distributionPoint")? {
                                    if name.is_ctx(0) {
                                        self.crl_dps.extend(general_name_uris(&name.children("fullName")?));
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn ext(&self, oid: &str) -> Option<&Ext> {
        self.exts.iter().find(|e| e.oid == oid)
    }

    pub fn has_ku(&self, bit: usize) -> Option<bool> {
        self.key_usage.as_ref().map(|k| bit_at(k, bit))
    }

    pub fn is_ca(&self) -> bool {
        matches!(self.basic_constraints, Some((true, _)))
    }

    pub fn valid_at(&self, t: Time) -> bool {
        t >= self.not_before && t <= self.not_after
    }

    /// Byte-exact name match plus a SHA-256/384/512 RSA/ECDSA signature by `parent`'s key.
    pub fn issued_by(&self, parent: &Cert) -> bool {
        if self.issuer != parent.subject {
            return false;
        }
        match bound_sig_alg(&self.sig_alg) {
            Some((family, h)) => verify_raw(&parent.key, family, h, &self.tbs, &self.signature),
            None => false,
        }
    }
}

/// DER certificate, or the first CERTIFICATE block of a PEM document.
pub(crate) fn parse_cert_auto(raw: &[u8]) -> Result<Cert, String> {
    if contains(raw, b"-----BEGIN") {
        let blocks = pem_blocks(raw, "CERTIFICATE")?;
        let first = blocks.first().ok_or("no CERTIFICATE PEM block")?;
        return Cert::parse(first).map_err(|e| e.0);
    }
    Cert::parse(raw).map_err(|e| e.0)
}

/// AIA caIssuers payload: PEM bundle, DER certificate, or PKCS#7 certs-only SignedData.
pub(crate) fn parse_cert_bundle(raw: &[u8]) -> Result<Vec<Cert>, String> {
    if contains(raw, b"-----BEGIN CERTIFICATE-----") {
        return pem_blocks(raw, "CERTIFICATE")?
            .iter()
            .map(|d| Cert::parse(d).map_err(|e| e.0))
            .collect();
    }
    match Cert::parse(raw) {
        Ok(c) => Ok(vec![c]),
        Err(cert_err) => {
            let sd = parse_signed_data(raw).map_err(|_| cert_err.0.clone())?;
            sd.certificates
                .iter()
                .map(|d| Cert::parse(d).map_err(|e| e.0))
                .collect()
        }
    }
}
