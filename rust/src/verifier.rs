//! 7-step local verifier: structure, CMS signature, messageImprint, policy/nonce, TSU profile,
//! certificate chain, revocation (OCSP → CRL). Stateless and in-memory.

use std::collections::HashSet;
use std::io::Read;
use std::time::Duration;

use subtle::ConstantTimeEq;

use crate::asn1::*;
use crate::config::*;
use crate::models::{CheckResult, ErrorInfo, RevocationInfo, VerifyResult};
use crate::transport::{is_http_url, Net, Transport, TransportError};
use crate::x509::*;

/// Options for [`verify`]. `token` and exactly one of `data` / `stream` / `digest` are required.
#[derive(Default)]
pub struct VerifyOptions<'a> {
    /// DER TimeStampToken or TimeStampResp.
    pub token: Option<&'a [u8]>,
    pub data: Option<&'a [u8]>,
    /// Read to EOF; never closed by the SDK.
    pub stream: Option<&'a mut dyn Read>,
    pub digest: Option<&'a [u8]>,
    /// Expected nonce (hex). `Some("")` is a usage error.
    pub nonce: Option<&'a str>,
    /// Default [`DEFAULT_POLICY_OID`].
    pub policy_oid: Option<&'a str>,
    /// Trust anchor (DER/PEM). None = fetch and SPKI-pin the Fidelir Root CA.
    pub ca: Option<&'a [u8]>,
    pub ocsp_url: Option<&'a str>,
    pub crl_url: Option<&'a str>,
    /// Revocation from this CRL; AIA fetching disabled.
    pub offline_crl: Option<&'a [u8]>,
    /// No network at all; requires `ca` and `offline_crl`.
    pub offline: bool,
    pub allow_http: bool,
    pub allow_private_network: bool,
    /// Per HTTP request; default [`DEFAULT_TIMEOUT`].
    pub timeout: Option<Duration>,
    /// Default [`crate::default_transport`].
    pub transport: Option<&'a Transport<'a>>,
}

pub(crate) fn input_count(data: bool, stream: bool, digest: bool) -> usize {
    data as usize + stream as usize + digest as usize
}

pub(crate) fn normalize_timeout(t: Option<Duration>) -> Result<Duration, String> {
    match t {
        None => Ok(DEFAULT_TIMEOUT),
        Some(d) if d.is_zero() || d > MAX_TIMEOUT => Err(format!(
            "timeout must be positive and at most {}s",
            MAX_TIMEOUT.as_secs()
        )),
        Some(d) => Ok(d),
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

// ── Steps 1/2: structure, signer, CMS signature (shared with stamp) ─────────

pub(crate) struct ParsedToken {
    pub token_der: Vec<u8>,
    pub tst_der: Vec<u8>,
    pub certs: Vec<Cert>,
    raw: Vec<u8>,
}

pub(crate) struct TstView<'a> {
    pub si: SignerInfo<'a>,
    pub tst: TstInfo<'a>,
}

impl ParsedToken {
    pub fn view(&self) -> TstView<'_> {
        let sd = parse_signed_data(&self.raw).expect("validated in parse_token");
        let si = parse_signer_info(&sd.signer_infos[0]).expect("validated in parse_token");
        let tst = parse_tst_info(&self.tst_der).expect("validated in parse_token");
        TstView { si, tst }
    }
}

/// Structure step: strict DER, TimeStampResp unwrapping, SignedData/TSTInfo shape, canonical genTime.
pub(crate) fn parse_token(raw: &[u8]) -> Result<ParsedToken, VErr> {
    assert_strict_der(raw)?;
    let top = read_one(raw, "Token")?;
    if !top.is_univ(T_SEQUENCE) || !top.constructed {
        return Err(verr!("Token is not a DER SEQUENCE"));
    }
    let mut token_der = raw;
    let kids = top.children("Token")?;
    if kids.first().is_some_and(|k| k.is_univ(T_SEQUENCE)) {
        let resp = parse_time_stamp_resp(raw)?;
        if resp.status != 0 && resp.status != 1 {
            return Err(verr!(
                "TimeStampResp status is not granted ({})",
                pki_status_name(resp.status)
            ));
        }
        token_der = resp
            .token
            .ok_or_else(|| verr!("TimeStampResp contains no timeStampToken"))?;
    }
    let sd = parse_signed_data(token_der)?;
    if sd.e_content_type != OID_TST_INFO {
        return Err(verr!("encapContentInfo is not id-ct-TSTInfo ({})", sd.e_content_type));
    }
    let e_content = sd.e_content.ok_or_else(|| verr!("encapContentInfo has no eContent"))?;
    assert_strict_der(e_content)?;
    let tst = parse_tst_info(e_content)?;
    if tst.version != 1 {
        return Err(verr!("TSTInfo.version must be v1, got {}", tst.version));
    }
    if sd.signer_infos.len() != 1 {
        return Err(verr!("Expected 1 SignerInfo, got {}", sd.signer_infos.len()));
    }
    let si = parse_signer_info(&sd.signer_infos[0])?;
    if let Some(sa) = &si.signed_attrs {
        assert_strict_der(sa)?;
    }
    let mut certs = Vec::new();
    for c in &sd.certificates {
        certs.push(Cert::parse(c).map_err(|e| verr!("Malformed embedded certificate: {}", e.0))?);
    }
    Ok(ParsedToken {
        token_der: token_der.to_vec(),
        tst_der: e_content.to_vec(),
        certs,
        raw: token_der.to_vec(),
    })
}

pub(crate) fn find_signer<'c>(pt: &'c ParsedToken, si: &SignerInfo) -> Result<&'c Cert, VErr> {
    if pt.certs.is_empty() {
        return Err(verr!("SignedData contains no embedded certificates"));
    }
    if let (Some(issuer), Some(serial)) = (si.sid_issuer, si.sid_serial) {
        return pt
            .certs
            .iter()
            .find(|c| int_eq(&c.serial, serial) && c.issuer == issuer)
            .ok_or_else(|| verr!("TSU signer certificate (serial={}) not found in token", int_hex(serial)));
    }
    let ski = si.sid_ski.unwrap_or_default();
    pt.certs
        .iter()
        .find(|c| c.ski.as_deref().is_some_and(|k| !k.is_empty() && ct_eq(k, ski)))
        .ok_or_else(|| verr!("TSU signer certificate matching SKI not found in token"))
}

fn check_signer_key(key: &PubKey, family: &str) -> Result<(), VErr> {
    match (key, family) {
        (PubKey::Rsa(k), "rsa") => {
            use rsa::traits::PublicKeyParts;
            let bits = k.n().bits();
            if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
                return Err(verr!("RSA key size {bits} outside {MIN_RSA_BITS}-{MAX_RSA_BITS}"));
            }
            Ok(())
        }
        (PubKey::Rsa(_), _) => Err(verr!(
            "signatureAlgorithm requires an EC key but the signer key is not EC"
        )),
        (PubKey::P256(_) | PubKey::P384(_) | PubKey::P521(_), "ec") => Ok(()),
        (PubKey::EcOther(c), "ec") => Err(verr!("Unsupported EC curve {c}")),
        (PubKey::P256(_) | PubKey::P384(_) | PubKey::P521(_) | PubKey::EcOther(_), _) => Err(verr!(
            "signatureAlgorithm requires an RSA key but the signer key is not RSA"
        )),
        (PubKey::Unsupported(t), _) => Err(verr!("Unsupported signer public key type {t}")),
    }
}

fn issuer_serial_matches(is: &[Node], signer: &Cert) -> bool {
    if is.len() != 2 {
        return false;
    }
    let Ok(gns) = is[0].seq("IssuerSerial.issuer") else {
        return false;
    };
    if gns.len() != 1 || !gns[0].is_ctx(4) || !gns[0].constructed {
        return false;
    }
    match (gns[0].explicit("directoryName"), is[1].int("IssuerSerial.serialNumber")) {
        (Ok(name), Ok(serial)) => name.full == signer.issuer.as_slice() && int_eq(serial, &signer.serial),
        _ => false,
    }
}

fn verify_ess(value: &Node, signer: &Cert, certs: &[Cert]) -> Result<(), VErr> {
    let scv2 = value
        .seq("SigningCertificateV2")
        .map_err(|_| verr!("Malformed SigningCertificateV2"))?;
    if scv2.is_empty() {
        return Err(verr!("Malformed SigningCertificateV2"));
    }
    let entries = scv2[0]
        .seq("SigningCertificateV2.certs")
        .map_err(|e| verr!("Malformed SigningCertificateV2: {}", e.0))?;
    if entries.is_empty() {
        return Err(verr!("SigningCertificateV2 contains no ESSCertIDv2 entries"));
    }
    for (idx, e) in entries.iter().enumerate() {
        let ess = e.seq("ESSCertIDv2").map_err(|_| verr!("Malformed ESSCertIDv2 entry"))?;
        if ess.is_empty() {
            return Err(verr!("Malformed ESSCertIDv2 entry"));
        }
        let mut k = 0;
        let mut h = Hash::Sha256;
        if ess[0].is_univ(T_SEQUENCE) {
            let alg = ess[0].alg_oid("ESSCertIDv2.hashAlgorithm")?;
            h = Hash::by_oid(&alg).ok_or_else(|| verr!("Disallowed ESSCertIDv2 hash algorithm OID: {alg}"))?;
            k += 1;
        }
        let cert_hash = ess
            .get(k)
            .ok_or_else(|| verr!("Malformed ESSCertIDv2 entry"))?
            .octets("ESSCertIDv2.certHash")?;
        k += 1;
        if cert_hash.len() != h.size() {
            return Err(verr!("ESSCertIDv2 certHash length does not match its hash algorithm"));
        }
        let mut issuer_serial = None;
        if let Some(n) = ess.get(k) {
            issuer_serial = Some(n.seq("ESSCertIDv2.issuerSerial")?);
            k += 1;
        }
        if k != ess.len() {
            return Err(verr!("Malformed ESSCertIDv2 entry"));
        }
        if idx == 0 {
            if !ct_eq(&h.digest(&signer.raw), cert_hash) {
                return Err(verr!("ESSCertIDv2 certificate hash does not match TSU certificate"));
            }
            if let Some(is) = issuer_serial {
                if !issuer_serial_matches(&is, signer) {
                    return Err(verr!("ESSCertIDv2 issuerSerial does not match TSU certificate"));
                }
            }
            continue;
        }
        if !certs.iter().any(|c| ct_eq(&h.digest(&c.raw), cert_hash)) {
            return Err(verr!("ESSCertIDv2 entry does not match any embedded certificate"));
        }
    }
    Ok(())
}

pub(crate) fn verify_cms_signature(pt: &ParsedToken, si: &SignerInfo, signer: &Cert) -> Result<(), VErr> {
    let h =
        Hash::by_oid(&si.digest_alg).ok_or_else(|| verr!("Disallowed CMS digest algorithm OID: {}", si.digest_alg))?;
    let alg =
        sig_alg_by_oid(&si.sig_alg).ok_or_else(|| verr!("Disallowed CMS signature algorithm OID: {}", si.sig_alg))?;
    if alg.hash.is_some_and(|ah| ah != h) {
        return Err(verr!(
            "CMS digestAlgorithm ({}) mismatches signatureAlgorithm",
            h.name()
        ));
    }
    check_signer_key(&signer.key, alg.family)?;
    let Some(signed_attrs) = si.signed_attrs.as_ref().filter(|_| !si.attrs.is_empty()) else {
        return Err(verr!("CMS SignerInfo missing required signedAttrs"));
    };
    let pick = |oid: &str, label: &str| -> Result<Node, VErr> {
        let found: Vec<&CmsAttr> = si.attrs.iter().filter(|a| a.typ == oid).collect();
        if found.len() != 1 || found[0].values.len() != 1 {
            return Err(verr!(
                "CMS signedAttrs must contain exactly one single-valued {label} attribute"
            ));
        }
        Ok(found[0].values[0])
    };
    let ct = pick(OID_CONTENT_TYPE, "content-type")?;
    let md = pick(OID_MESSAGE_DIGEST, "message-digest")?;
    let scv2 = pick(OID_SIGNING_CERT_V2, "SigningCertificateV2")?;
    if ct.oid("content-type").ok().as_deref() != Some(OID_TST_INFO) {
        return Err(verr!("Signed content-type attribute is not id-ct-TSTInfo"));
    }
    if !ct_eq(md.octets("message-digest")?, &h.digest(&pt.tst_der)) {
        return Err(verr!("CMS message-digest does not match TSTInfo DER"));
    }
    verify_ess(&scv2, signer, &pt.certs)?;
    if !verify_raw(&signer.key, alg.family, h, signed_attrs, si.signature) {
        return Err(verr!("Cryptographic signature verification failed"));
    }
    Ok(())
}

// ── Step 5: TSU profile ─────────────────────────────────────────────────────

fn check_tsu_profile(tsu: &Cert, gen_time: Time) -> Result<(), VErr> {
    if tsu.is_ca() {
        return Err(verr!("TSU certificate has BasicConstraints CA=TRUE"));
    }
    if tsu.has_ku(KU_DIGITAL_SIGNATURE) == Some(false) && tsu.has_ku(KU_CONTENT_COMMITMENT) == Some(false) {
        return Err(verr!("TSU KeyUsage lacks digitalSignature/contentCommitment"));
    }
    let eku = tsu
        .ext(OID_EXT_EKU)
        .ok_or_else(|| verr!("TSU certificate missing ExtendedKeyUsage"))?;
    if !eku.critical {
        return Err(verr!("TSU ExtendedKeyUsage is not marked critical"));
    }
    if tsu.eku.as_deref() != Some(&[OID_EKU_TIMESTAMPING.to_string()][..]) {
        return Err(verr!("TSU ExtendedKeyUsage must contain ONLY id-kp-timeStamping"));
    }
    if !tsu.valid_at(gen_time) {
        return Err(verr!(
            "genTime {} outside TSU validity [{}, {}]",
            gen_time.fmt_millis(),
            tsu.not_before.fmt_seconds(),
            tsu.not_after.fmt_seconds()
        ));
    }
    Ok(())
}

// ── Step 6: depth-first chain building with bounded AIA caIssuers fetching ──

/// (skip, validated addresses to pin) for a certificate-embedded URL; records a warning when blocked.
fn policy_skip(
    net: &Net,
    kind: &str,
    url: &str,
    warnings: &mut Vec<String>,
) -> Result<(bool, Option<Vec<std::net::SocketAddr>>), TransportError> {
    match net.policy_check(url)? {
        (Some(reason), _) => {
            warnings.push(format!("Skipped {kind} URL {url}: {reason}"));
            Ok((true, None))
        }
        (None, addrs) => Ok((false, addrs)),
    }
}

struct ChainCtx<'a> {
    root: &'a Cert,
    root_path_len: Option<u64>,
    gen_time: Time,
    allow_aia: bool,
    net: &'a Net<'a>,
    pool: Vec<Cert>,
    known: HashSet<Vec<u8>>,
    budget: usize,
    transport_err: Option<String>,
    fetched: HashSet<String>,
}

impl ChainCtx<'_> {
    fn fetch_aia(&mut self, aia: &[String], warnings: &mut Vec<String>) -> bool {
        let mut added = false;
        for url in aia {
            if !self.fetched.insert(url.clone()) {
                continue;
            }
            let addrs = match policy_skip(self.net, "AIA caIssuers", url, warnings) {
                Err(e) => {
                    self.transport_err = Some(e.0);
                    continue;
                }
                Ok((true, _)) => continue,
                Ok((false, addrs)) => addrs,
            };
            if self.budget == 0 {
                break;
            }
            self.budget -= 1;
            let raw = match self.net.fetch_pinned("GET", url, MAX_HTTP_BYTES, None, None, addrs) {
                Ok(r) => r,
                Err(e) => {
                    self.transport_err = Some(e.0);
                    continue;
                }
            };
            let bundle = match parse_cert_bundle(&raw) {
                Ok(b) => b,
                Err(e) => {
                    warnings.push(format!("Ignored unusable AIA caIssuers response ({url}): {e}"));
                    continue;
                }
            };
            let mut fresh = false;
            for c in bundle {
                if self.known.insert(c.raw.clone()) {
                    self.pool.push(c);
                    fresh = true;
                }
            }
            if fresh {
                warnings.push(format!("Fetched missing intermediate CA via AIA caIssuers ({url})"));
                added = true;
            }
        }
        added
    }

    fn acceptable(&self, child: &Cert, cand: &Cert, ca_below: usize) -> bool {
        if !child.issued_by(cand) {
            return false;
        }
        match cand.basic_constraints {
            Some((true, path)) if path.is_none_or(|p| ca_below as u64 <= p) => {}
            _ => return false,
        }
        if cand.has_ku(KU_KEY_CERT_SIGN) == Some(false) {
            return false;
        }
        cand.valid_at(self.gen_time)
    }

    /// Returns the chain as indices: usize::MAX for the TSU, pool indices otherwise (root implied).
    fn dfs(&mut self, tsu: &Cert, chain: &mut Vec<usize>, warnings: &mut Vec<String>) -> bool {
        let intermediates = chain.len() - 1;
        let cur_idx = *chain.last().unwrap_or(&usize::MAX);
        let (cur_issuer, cur_aia, issued_by_root) = {
            let cur = if cur_idx == usize::MAX {
                tsu
            } else {
                &self.pool[cur_idx]
            };
            (cur.issuer.clone(), cur.aia_ca_issuers.clone(), cur.issued_by(self.root))
        };
        if issued_by_root && self.root_path_len.is_none_or(|p| intermediates as u64 <= p) {
            return true;
        }
        if intermediates >= MAX_CHAIN_INTERMEDIATES {
            return false;
        }
        let mut tried: HashSet<usize> = HashSet::new();
        loop {
            let snapshot = self.pool.len();
            for i in 0..snapshot {
                if tried.contains(&i) || chain.contains(&i) || self.pool[i].subject != cur_issuer {
                    continue;
                }
                tried.insert(i);
                let ok = {
                    let cur = if cur_idx == usize::MAX {
                        tsu
                    } else {
                        &self.pool[cur_idx]
                    };
                    self.acceptable(cur, &self.pool[i], intermediates)
                };
                if !ok {
                    continue;
                }
                chain.push(i);
                if self.dfs(tsu, chain, warnings) {
                    return true;
                }
                chain.pop();
            }
            if !self.allow_aia || !self.fetch_aia(&cur_aia, warnings) {
                return false;
            }
        }
    }
}

/// Returns (issuer of the TSU, chain length including TSU and root).
fn verify_chain<'p>(
    tsu: &'p Cert,
    embedded: &[Cert],
    root: &'p Cert,
    gen_time: Time,
    allow_aia: bool,
    net: &Net,
    warnings: &mut Vec<String>,
) -> Result<(Cert, usize), StepErr> {
    let Some((root_ca, root_path_len)) = root.basic_constraints else {
        return Err(verr!("Trust anchor missing BasicConstraints").into());
    };
    if !root_ca {
        return Err(verr!("Trust anchor BasicConstraints CA is FALSE").into());
    }
    if root.has_ku(KU_KEY_CERT_SIGN) == Some(false) {
        return Err(verr!("Trust anchor KeyUsage missing keyCertSign").into());
    }
    if !root.valid_at(gen_time) {
        return Err(verr!("genTime outside Root CA validity window").into());
    }
    if !root.issued_by(root) {
        return Err(verr!("Root CA self-signature invalid").into());
    }
    let mut ctx = ChainCtx {
        root,
        root_path_len,
        gen_time,
        allow_aia,
        net,
        pool: Vec::new(),
        known: HashSet::from([tsu.raw.clone(), root.raw.clone()]),
        budget: MAX_AIA_FETCHES,
        transport_err: None,
        fetched: HashSet::new(),
    };
    for c in embedded {
        if ctx.known.insert(c.raw.clone()) {
            ctx.pool.push(c.clone());
        }
    }
    let mut chain = vec![usize::MAX];
    if !ctx.dfs(tsu, &mut chain, warnings) {
        if let Some(e) = ctx.transport_err {
            return Err(StepErr::T(format!(
                "Cannot build X.509 chain: AIA caIssuers fetch failed: {e}"
            )));
        }
        return Err(verr!("Cannot build verified X.509 chain from TSU certificate to trust anchor").into());
    }
    let issuer = match chain.get(1) {
        Some(&i) => ctx.pool[i].clone(),
        None => root.clone(),
    };
    Ok((issuer, chain.len() + 1))
}

// ── Step 7a: OCSP (RFC 6960) ────────────────────────────────────────────────

fn ocsp_status_name(s: i64) -> String {
    match s {
        1 => "MALFORMED_REQUEST".into(),
        2 => "INTERNAL_ERROR".into(),
        3 => "TRY_LATER".into(),
        5 => "SIG_REQUIRED".into(),
        6 => "UNAUTHORIZED".into(),
        _ => format!("status({s})"),
    }
}

fn matches_responder_id(c: &Cert, rid: &Node) -> bool {
    if rid.class != CLASS_CONTEXT {
        return false;
    }
    match (rid.tag, rid.explicit("ResponderID")) {
        (1, Ok(name)) => name.full == c.subject.as_slice(),
        (2, Ok(kh)) => kh.octets("KeyHash").is_ok_and(|k| ct_eq(&sha1(&c.spki_bits), k)),
        _ => false,
    }
}

fn resolve_ocsp_signer(rid: &Node, embedded: &[Node], issuer: &Cert, now: Time) -> Result<Cert, VErr> {
    if matches_responder_id(issuer, rid) {
        return Ok(issuer.clone());
    }
    for raw in embedded {
        let Ok(cand) = Cert::parse(raw.full) else { continue };
        if !matches_responder_id(&cand, rid) {
            continue;
        }
        if !cand.issued_by(issuer) {
            return Err(verr!("OCSP responder certificate is not issued by the TSU issuer"));
        }
        if !cand.valid_at(now) {
            return Err(verr!("OCSP responder certificate expired or not yet valid"));
        }
        if cand.has_ku(KU_DIGITAL_SIGNATURE) == Some(false) {
            return Err(verr!("OCSP responder certificate missing digitalSignature KeyUsage"));
        }
        let Some(eku) = &cand.eku else {
            return Err(verr!("OCSP responder certificate missing ExtendedKeyUsage"));
        };
        if !eku.iter().any(|e| e == OID_EKU_OCSP_SIGNING) {
            return Err(verr!("OCSP responder certificate missing id-kp-OCSPSigning EKU"));
        }
        if cand.ext(OID_OCSP_NOCHECK).is_none() {
            return Err(verr!(
                "OCSP responder certificate missing id-pkix-ocsp-nocheck extension"
            ));
        }
        return Ok(cand);
    }
    Err(verr!("No valid OCSP responder certificate matching ResponderID"))
}

fn check_ocsp(
    tsu: &Cert,
    issuer: &Cert,
    url: &str,
    net: &Net,
    pinned_addrs: Option<Vec<std::net::SocketAddr>>,
) -> Result<RevocationInfo, StepErr> {
    let name_hash = sha1(&issuer.subject);
    let key_hash = sha1(&issuer.spki_bits);
    let (_, serial_mag) = int_canon(&tsu.serial);
    let sha1_alg = seq(&[&enc_oid(OID_SHA1).unwrap_or_default(), &[0x05, 0x00]]);
    let cert_id = seq(&[
        &sha1_alg,
        &tlv(0x04, &name_hash),
        &tlv(0x04, &key_hash),
        &enc_uint(&serial_mag),
    ]);
    let req = seq(&[&seq(&[&seq(&[&seq(&[&cert_id])])])]);
    let body = net.fetch_pinned(
        "POST",
        url,
        MAX_HTTP_BYTES,
        Some(&req),
        Some("application/ocsp-request"),
        pinned_addrs,
    )?;

    let malformed = |e: VErr| verr!("Malformed OCSPResponse DER: {}", e.0);
    let resp = read_one(&body, "OCSPResponse")
        .and_then(|n| n.seq("OCSPResponse"))
        .map_err(malformed)?;
    if resp.is_empty() || !resp[0].is_univ(T_ENUMERATED) {
        return Err(verr!("Malformed OCSPResponse DER: missing responseStatus").into());
    }
    let status = if resp[0].body.len() == 1 {
        resp[0].body[0] as i64
    } else {
        -1
    };
    if status != 0 {
        return Err(verr!(
            "OCSP responder returned non-successful status: {}",
            ocsp_status_name(status)
        )
        .into());
    }
    let rb = resp
        .get(1)
        .filter(|n| n.is_ctx(0))
        .ok_or_else(|| verr!("Malformed OCSPResponse DER: missing responseBytes"))?
        .explicit("responseBytes")?
        .seq("ResponseBytes")?;
    if rb.len() != 2 {
        return Err(verr!("Malformed OCSPResponse DER: malformed responseBytes").into());
    }
    let rtype = rb[0].oid("responseType")?;
    if rtype != OID_OCSP_BASIC {
        return Err(verr!("Unsupported OCSP responseType {rtype}").into());
    }
    let basic_der = rb[1].octets("response")?;
    let bad_basic = |e: VErr| verr!("Malformed BasicOCSPResponse: {}", e.0);
    let basic = read_one(basic_der, "BasicOCSPResponse")
        .and_then(|n| n.seq("BasicOCSPResponse"))
        .map_err(bad_basic)?;
    if basic.len() < 3 {
        return Err(verr!("Malformed BasicOCSPResponse: missing fields").into());
    }
    let tbs = basic[0];
    let sig_alg = basic[1].alg_oid("BasicOCSPResponse.signatureAlgorithm")?;
    let sig = basic[2].bits("BasicOCSPResponse.signature")?;
    let certs: Vec<Node> = match basic.get(3) {
        Some(n) if n.is_ctx(0) => n.explicit("certs")?.seq("certs")?,
        _ => Vec::new(),
    };
    let rd = tbs
        .seq("ResponseData")
        .map_err(|e| verr!("Malformed OCSP ResponseData: {}", e.0))?;
    let mut i = 0;
    if rd.first().is_some_and(|n| n.is_ctx(0)) {
        i += 1;
    }
    if rd.len() < i + 3 {
        return Err(verr!("Malformed OCSP ResponseData: missing fields").into());
    }
    let rid = rd[i];
    parse_time(&rd[i + 1], "producedAt")?;
    let responses = rd[i + 2].seq("responses")?;

    let now = Time::now();
    let signer = resolve_ocsp_signer(&rid, &certs, issuer, now)?;
    let Some((family, h)) = bound_sig_alg(&sig_alg) else {
        return Err(verr!("Disallowed OCSP signature hash algorithm: {sig_alg}").into());
    };
    if !verify_raw(&signer.key, family, h, tbs.full, sig) {
        return Err(verr!("Cryptographic signature verification failed").into());
    }
    if responses.len() != 1 {
        return Err(verr!(
            "OCSP response must contain exactly one SingleResponse, got {}",
            responses.len()
        )
        .into());
    }
    let sr = responses[0].seq("SingleResponse")?;
    if sr.len() < 3 {
        return Err(verr!("Malformed SingleResponse").into());
    }
    let cid = sr[0].seq("CertID")?;
    let cid_ok = cid.len() == 4
        && cid[0].alg_oid("CertID.hashAlgorithm").ok().as_deref() == Some(OID_SHA1)
        && cid[1].octets("issuerNameHash").is_ok_and(|v| ct_eq(v, &name_hash))
        && cid[2].octets("issuerKeyHash").is_ok_and(|v| ct_eq(v, &key_hash))
        && cid[3].int("serialNumber").is_ok_and(|v| int_eq(v, &tsu.serial));
    if !cid_ok {
        return Err(verr!("OCSP response CertID does not match TSU certificate and issuer").into());
    }
    let cert_status = sr[1];
    let this_update = parse_time(&sr[2], "thisUpdate")?;
    let mut next_update = None;
    for n in &sr[3..] {
        if n.is_ctx(0) {
            next_update = Some(parse_time(&n.explicit("nextUpdate")?, "nextUpdate")?);
        }
    }
    if this_update > now.add_secs(CLOCK_SKEW_SECS) {
        return Err(verr!("OCSP thisUpdate missing or in the future").into());
    }
    let Some(next_update) = next_update else {
        return Err(verr!("OCSP response missing mandatory nextUpdate").into());
    };
    if now.add_secs(-CLOCK_SKEW_SECS) > next_update {
        return Err(verr!("OCSP response expired at {}", next_update.fmt_seconds()).into());
    }
    if cert_status.class != CLASS_CONTEXT || cert_status.tag > 2 {
        return Err(verr!("Unrecognized OCSP certStatus").into());
    }
    match cert_status.tag {
        1 => {
            let at = cert_status
                .children("RevokedInfo")
                .ok()
                .and_then(|k| k.first().and_then(|t| parse_time(t, "revocationTime").ok()))
                .map(|t| t.fmt_seconds())
                .unwrap_or_default();
            return Err(verr!("TSU certificate is REVOKED via OCSP (at {at})").into());
        }
        2 => return Err(verr!("OCSP responder returned UNKNOWN status for TSU certificate").into()),
        _ => {}
    }
    Ok(RevocationInfo {
        method: "ocsp".into(),
        status: "good".into(),
        source: url.into(),
        this_update: Some(this_update.fmt_seconds()),
        next_update: Some(next_update.fmt_seconds()),
        fallback_used: false,
    })
}

// ── Step 7b: CRL ────────────────────────────────────────────────────────────

fn check_idp(value: &[u8]) -> Result<(), VErr> {
    let idp = read_one(value, "IssuingDistributionPoint")?.seq("IssuingDistributionPoint")?;
    for f in idp {
        let restricts = match f.tag {
            0 => true,
            1 => false,
            2 | 4 | 5 => f.body.first().is_some_and(|&b| b != 0),
            3 => f.body.len() > 1 && f.body[1..].iter().any(|&b| b != 0),
            _ => true,
        };
        if f.class != CLASS_CONTEXT || restricts {
            return Err(verr!(
                "CRL IssuingDistributionPoint restricts scope (partitioned/indirect/CA-only/reason-subset)"
            ));
        }
    }
    Ok(())
}

fn check_crl(tsu: &Cert, issuer: &Cert, raw: &[u8], source: &str, fallback: bool) -> Result<RevocationInfo, VErr> {
    let malformed = |e: String| verr!("Malformed CRL ({source}): {e}");
    let der = if contains(raw, b"-----BEGIN X509 CRL-----") {
        pem_blocks(raw, "X509 CRL")
            .map_err(malformed)?
            .into_iter()
            .next()
            .ok_or_else(|| malformed("no PEM block".into()))?
    } else {
        raw.to_vec()
    };
    let top = read_one(&der, "CertificateList")
        .and_then(|n| n.seq("CertificateList"))
        .map_err(|e| malformed(e.0))?;
    if top.len() != 3 {
        return Err(malformed("unexpected number of fields".into()));
    }
    let tbs_node = top[0];
    let parsed = (|| -> Result<_, VErr> {
        let sig_alg = top[1].alg_oid("CertificateList.signatureAlgorithm")?;
        let sig = top[2].bits("CertificateList.signature")?;
        let tbs = tbs_node.seq("TBSCertList")?;
        let mut i = 0;
        if tbs.first().is_some_and(|n| n.is_univ(T_INTEGER)) {
            i += 1;
        }
        if tbs.len() < i + 3 {
            return Err(verr!("TBSCertList: missing fields"));
        }
        tbs[i].alg_oid("TBSCertList.signature")?;
        tbs[i + 1].seq("TBSCertList.issuer")?;
        let issuer_der = tbs[i + 1].full;
        let this_update = parse_time(&tbs[i + 2], "thisUpdate")?;
        let mut next_update = None;
        let mut revoked: Vec<(Vec<u8>, Time)> = Vec::new();
        let mut exts: Vec<(String, Vec<u8>)> = Vec::new();
        for n in &tbs[i + 3..] {
            if n.is_univ(T_UTC_TIME) || n.is_univ(T_GENERALIZED_TIME) {
                next_update = Some(parse_time(n, "nextUpdate")?);
            } else if n.is_univ(T_SEQUENCE) {
                for rc in n.children("revokedCertificates")? {
                    let k = rc.seq("RevokedCertificate")?;
                    if k.len() < 2 {
                        return Err(verr!("RevokedCertificate: malformed"));
                    }
                    revoked.push((
                        k[0].int("userCertificate")?.to_vec(),
                        parse_time(&k[1], "revocationDate")?,
                    ));
                }
            } else if n.is_ctx(0) {
                for e in n.explicit("crlExtensions")?.seq("Extensions")? {
                    let f = e.seq("Extension")?;
                    if f.len() < 2 {
                        return Err(verr!("Extension: malformed"));
                    }
                    exts.push((
                        f[0].oid("Extension.extnID")?,
                        f[f.len() - 1].octets("extnValue")?.to_vec(),
                    ));
                }
            } else {
                return Err(verr!("TBSCertList: unexpected field"));
            }
        }
        Ok((sig_alg, sig, issuer_der, this_update, next_update, revoked, exts))
    })()
    .map_err(|e| malformed(e.0))?;
    let (sig_alg, sig, issuer_der, this_update, next_update, revoked, exts) = parsed;

    if issuer_der != issuer.subject.as_slice() {
        return Err(verr!("CRL issuer does not match TSU issuer subject"));
    }
    if issuer.has_ku(KU_CRL_SIGN) == Some(false) {
        return Err(verr!("TSU issuer certificate missing cRLSign KeyUsage"));
    }
    let Some((family, h)) = bound_sig_alg(&sig_alg) else {
        return Err(verr!("Disallowed CRL signature hash algorithm: {sig_alg}"));
    };
    if !verify_raw(&issuer.key, family, h, tbs_node.full, sig) {
        return Err(verr!("CRL signature is NOT valid under issuer CA"));
    }
    for (oid, _) in &exts {
        if oid == OID_EXT_DELTA_CRL {
            return Err(verr!("Delta CRL is not accepted as a full revocation list"));
        }
    }
    for (oid, value) in &exts {
        if oid == OID_EXT_IDP {
            check_idp(value)?;
        }
    }
    let now = Time::now();
    if this_update > now.add_secs(CLOCK_SKEW_SECS) {
        return Err(verr!("CRL thisUpdate is in the future"));
    }
    let Some(next_update) = next_update else {
        return Err(verr!("CRL missing mandatory nextUpdate"));
    };
    if now.add_secs(-CLOCK_SKEW_SECS) > next_update {
        return Err(verr!("CRL expired at {}", next_update.fmt_seconds()));
    }
    if let Some((_, at)) = revoked.iter().find(|(s, _)| int_eq(s, &tsu.serial)) {
        return Err(verr!("TSU certificate is REVOKED in CRL (at {})", at.fmt_seconds()));
    }
    Ok(RevocationInfo {
        method: "crl".into(),
        status: "good".into(),
        source: source.into(),
        this_update: Some(this_update.fmt_seconds()),
        next_update: Some(next_update.fmt_seconds()),
        fallback_used: fallback,
    })
}

/// override → first certificate-embedded URL (subject to network policy) → default.
/// Returns the URL and the validated addresses to pin (None for trusted-configuration URLs).
fn select_url(
    net: &Net,
    over: Option<&str>,
    embedded: &[String],
    kind: &str,
    default: &str,
    warnings: &mut Vec<String>,
) -> Result<(String, Option<Vec<std::net::SocketAddr>>), TransportError> {
    if let Some(o) = over.filter(|o| !o.is_empty()) {
        return Ok((o.to_string(), None));
    }
    if let Some(first) = embedded.first() {
        let (skip, addrs) = policy_skip(net, kind, first, warnings)?;
        if !skip {
            return Ok((first.clone(), addrs));
        }
    }
    Ok((default.to_string(), None))
}

fn parse_nonce(s: &str) -> Option<Vec<u8>> {
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if h.is_empty() || h.len() > 256 || !h.bytes().all(|c| c.is_ascii_hexdigit()) || s.len() > 258 {
        return None;
    }
    let padded = if h.len() % 2 == 1 {
        format!("0{h}")
    } else {
        h.to_string()
    };
    let bytes = hex::decode(padded).ok()?;
    let nz = bytes.iter().position(|&x| x != 0).unwrap_or(bytes.len());
    Some(bytes[nz..].to_vec())
}

// ── VERIFY (public API) ─────────────────────────────────────────────────────

const CHECK_STEPS: [&str; 7] = [
    "structure",
    "cmsSignature",
    "messageImprint",
    "policyAndNonce",
    "tsuProfile",
    "certChain",
    "revocation",
];

/// Verifies an RFC 3161 TimeStampToken entirely in memory across all 7 mandatory checks.
/// Never touches the filesystem, never prints, and never panics on hostile input.
pub fn verify(opts: VerifyOptions) -> VerifyResult {
    let mut res = VerifyResult::empty(2);
    let fail = |mut res: VerifyResult, exit: i32, category: &str, step: &str, msg: String| -> VerifyResult {
        res.valid = false;
        res.exit_code = exit;
        if CHECK_STEPS.contains(&step) {
            res.set_check(step, false, &msg);
        }
        res.error = Some(ErrorInfo {
            category: category.into(),
            step: step.into(),
            message: msg,
        });
        res
    };
    let VerifyOptions {
        token,
        data,
        stream,
        digest,
        nonce,
        policy_oid,
        ca,
        ocsp_url,
        crl_url,
        offline_crl,
        offline,
        allow_http,
        allow_private_network,
        timeout,
        transport,
    } = opts;

    let Some(token) = token else {
        return fail(res, 1, "usage", "input", "token is required".into());
    };
    if input_count(data.is_some(), stream.is_some(), digest.is_some()) != 1 {
        return fail(
            res,
            1,
            "usage",
            "input",
            "Specify exactly one of data, stream, or digest".into(),
        );
    }
    let mut expected_nonce = None;
    if let Some(n) = nonce {
        match parse_nonce(n) {
            Some(v) => expected_nonce = Some(v),
            None => return fail(res, 1, "usage", "input", format!("Invalid nonce hex: {n:?}")),
        }
    }
    for (label, url) in [("ocspUrl", ocsp_url), ("crlUrl", crl_url)] {
        if let Some(u) = url {
            if !is_http_url(u) {
                return fail(
                    res,
                    1,
                    "usage",
                    "input",
                    format!("Invalid {label}: unsupported URL scheme"),
                );
            }
        }
    }
    if offline && (ca.is_none() || offline_crl.is_none()) {
        return fail(
            res,
            1,
            "usage",
            "input",
            "Offline mode requires ca and offlineCrl".into(),
        );
    }
    let timeout = match normalize_timeout(timeout) {
        Ok(t) => t,
        Err(e) => return fail(res, 1, "usage", "input", e),
    };
    let policy = policy_oid.unwrap_or(DEFAULT_POLICY_OID);
    let net = Net {
        allow_http,
        allow_private_network,
        timeout,
        transport,
    };

    let root = match ca {
        Some(ca) => match parse_cert_auto(ca) {
            Ok(r) => r,
            Err(e) => {
                return fail(
                    res,
                    1,
                    "usage",
                    "trustAnchor",
                    format!("Cannot parse Root CA certificate: {e}"),
                )
            }
        },
        None => {
            let raw = match net.fetch("GET", DEFAULT_CA_URL, MAX_HTTP_BYTES, None, None) {
                Ok(r) => r,
                Err(e) => return fail(res, 1, "transport", "trustAnchor", format!("Cannot fetch Root CA: {e}")),
            };
            let root = match parse_cert_auto(&raw) {
                Ok(r) => r,
                Err(e) => {
                    return fail(
                        res,
                        2,
                        "verification",
                        "trustAnchor",
                        format!("Cannot parse fetched Root CA certificate: {e}"),
                    )
                }
            };
            use sha2::Digest;
            let got = hex::encode(sha2::Sha256::digest(&root.spki));
            if !ct_eq(got.as_bytes(), DEFAULT_ROOT_SPKI_PIN.as_bytes()) {
                return fail(
                    res,
                    2,
                    "verification",
                    "trustAnchor",
                    format!("Auto-fetched Root CA SPKI pin mismatch: got={got} expected={DEFAULT_ROOT_SPKI_PIN}"),
                );
            }
            root
        }
    };

    let mut step = "structure";
    let outcome = (|| -> Result<(), StepErr> {
        let pt = parse_token(token)?;
        let TstView { si, tst } = pt.view();
        res.serial = Some(int_hex(tst.serial));
        res.gen_time = Some(tst.gen_time.fmt_millis());
        res.set_check("structure", true, "valid CMS SignedData / TSTInfo");

        step = "cmsSignature";
        let signer = find_signer(&pt, &si)?;
        verify_cms_signature(&pt, &si, signer)?;
        res.set_check("cmsSignature", true, "CMS signature & ESSCertIDv2 valid");

        step = "messageImprint";
        let h = Hash::by_oid(&tst.imprint_alg)
            .ok_or_else(|| verr!("Unsupported messageImprint hash OID: {}", tst.imprint_alg))?;
        res.hash_algorithm = Some(h.label().into());
        res.imprint = Some(hex::encode(tst.hashed_message));
        let expected =
            hash_input(data, stream, digest, h).map_err(|e| StepErr::Io(format!("Cannot read input stream: {e}")))?;
        if !ct_eq(tst.hashed_message, &expected) {
            return Err(verr!(
                "messageImprint mismatch: token={} input={}",
                hex::encode(tst.hashed_message),
                hex::encode(&expected)
            )
            .into());
        }
        res.set_check(
            "messageImprint",
            true,
            &format!("{} matches ({}...)", h.label(), &hex::encode(&expected)[..16]),
        );

        step = "policyAndNonce";
        res.policy = Some(tst.policy.clone());
        res.nonce = tst.nonce.map(int_hex);
        if tst.policy != policy {
            return Err(verr!("Policy OID mismatch: token={} expected={policy}", tst.policy).into());
        }
        let nonce_note = match &expected_nonce {
            Some(exp) => {
                let matches = tst.nonce.is_some_and(|n| {
                    let (neg, mag) = int_canon(n);
                    !neg && mag == *exp
                });
                if !matches {
                    let got = tst.nonce.map(int_hex).unwrap_or_else(|| "none".into());
                    return Err(verr!("Nonce mismatch: expected={} token={got}", mag_hex(exp)).into());
                }
                format!("nonce={:0>16}", mag_hex(exp))
            }
            None if tst.nonce.is_some() => "nonce=present (unchecked)".into(),
            None => "nonce=none (unchecked)".into(),
        };
        res.set_check("policyAndNonce", true, &format!("policy={}, {nonce_note}", tst.policy));

        step = "tsuProfile";
        check_tsu_profile(signer, tst.gen_time)?;
        let gt = res.gen_time.clone().unwrap_or_default();
        res.set_check(
            "tsuProfile",
            true,
            &format!("CA:FALSE, critical-only timeStamping EKU, KeyUsage & validity at {gt}"),
        );

        step = "certChain";
        let allow_aia = offline_crl.is_none() && !offline;
        let (issuer, chain_len) = verify_chain(
            signer,
            &pt.certs,
            &root,
            tst.gen_time,
            allow_aia,
            &net,
            &mut res.warnings,
        )?;
        let root_subject = rfc4514(&root.subject)?;
        res.chain_length = Some(chain_len);
        res.root_subject = Some(root_subject.clone());
        res.set_check(
            "certChain",
            true,
            &format!("{chain_len}-cert chain verified against {root_subject}"),
        );

        step = "revocation";
        let rev = match offline_crl {
            Some(crl) => check_crl(signer, &issuer, crl, "offline-memory", false)?,
            None => {
                let (target, target_addrs) = select_url(
                    &net,
                    ocsp_url,
                    &signer.aia_ocsp,
                    "AIA OCSP",
                    DEFAULT_OCSP_URL,
                    &mut res.warnings,
                )?;
                match check_ocsp(signer, &issuer, &target, &net, target_addrs) {
                    Err(StepErr::T(msg)) => {
                        let (crl_target, crl_addrs) = select_url(
                            &net,
                            crl_url,
                            &signer.crl_dps,
                            "CRL distribution point",
                            DEFAULT_CRL_URL,
                            &mut res.warnings,
                        )?;
                        res.warnings.push(format!(
                            "OCSP transport unavailable ({msg}); fell back to CRL {crl_target}"
                        ));
                        let crl = net.fetch_pinned("GET", &crl_target, MAX_CRL_HTTP_BYTES, None, None, crl_addrs)?;
                        check_crl(signer, &issuer, &crl, &crl_target, true)?
                    }
                    other => other?,
                }
            }
        };
        let detail = if rev.method == "ocsp" {
            format!(
                "OCSP good (thisUpdate={}, nextUpdate={})",
                rev.this_update.as_deref().unwrap_or(""),
                rev.next_update.as_deref().unwrap_or("")
            )
        } else {
            format!(
                "CRL good ({}, nextUpdate={})",
                rev.source,
                rev.next_update.as_deref().unwrap_or("")
            )
        };
        res.revocation = Some(rev);
        res.set_check("revocation", true, &detail);
        Ok(())
    })();

    match outcome {
        Ok(()) => {
            res.valid = true;
            res.exit_code = 0;
            res.error = None;
            res
        }
        Err(StepErr::Io(msg)) => fail(res, 1, "io", step, msg),
        Err(StepErr::T(msg)) => fail(res, 1, "transport", step, msg),
        Err(StepErr::V(msg)) => fail(res, 2, "verification", step, msg),
    }
}

impl VerifyResult {
    pub(crate) fn set_check(&mut self, name: &str, passed: bool, detail: &str) {
        let c = CheckResult {
            passed,
            detail: detail.to_string(),
        };
        match self.checks.iter_mut().find(|(k, _)| k == name) {
            Some(slot) => slot.1 = c,
            None => self.checks.push((name.to_string(), c)),
        }
    }
}
