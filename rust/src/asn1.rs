//! Strict DER walker, a minimal borrowing DER reader/writer, and the RFC 3161 / CMS structures.

use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use sha2::Digest;

use crate::config::*;
use crate::transport::TransportError;

/// A cryptographic / structural / policy failure.
#[derive(Debug, Clone)]
pub(crate) struct VErr(pub String);

macro_rules! verr {
    ($($t:tt)*) => { $crate::asn1::VErr(format!($($t)*)) };
}
pub(crate) use verr;

/// A step failure: verification or transport.
#[derive(Debug, Clone)]
pub(crate) enum StepErr {
    V(String),
    T(String),
    Io(String),
}

impl From<VErr> for StepErr {
    fn from(e: VErr) -> Self {
        StepErr::V(e.0)
    }
}

impl From<TransportError> for StepErr {
    fn from(e: TransportError) -> Self {
        StepErr::T(e.0)
    }
}

// ── Strict DER (docs/sdk-contract.md §6) ────────────────────────────────────

const UNIVERSAL_PRIMITIVE: [u8; 22] = [
    1, 2, 3, 4, 5, 6, 9, 10, 12, 13, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30,
];

fn der_fail(reason: &str, off: usize) -> VErr {
    verr!("Non-DER encoding: {reason} at offset {off}")
}

/// End offset of an element already validated by `der_walk`.
fn der_element_end(b: &[u8], off: usize) -> usize {
    let mut p = off + 1;
    if b[off] & 0x1f == 0x1f {
        while b[p] & 0x80 != 0 {
            p += 1;
        }
        p += 1;
    }
    let mut l = b[p] as usize;
    p += 1;
    if l & 0x80 != 0 {
        let n = l & 0x7f;
        l = 0;
        for i in 0..n {
            l = (l << 8) | b[p + i] as usize;
        }
        p += n;
    }
    p + l
}

fn der_walk(b: &[u8], mut off: usize, end: usize, depth: usize) -> Result<(), VErr> {
    while off < end {
        let start = off;
        let tag = b[off];
        off += 1;
        if tag & 0x1f == 0x1f {
            let mut first = true;
            let mut num: u64 = 0;
            loop {
                if off >= end {
                    return Err(der_fail("truncated", start));
                }
                let c = b[off];
                off += 1;
                if first && c == 0x80 {
                    return Err(der_fail("non-minimal tag", start));
                }
                first = false;
                num = (num << 7) | (c & 0x7f) as u64;
                if num > 1 << 28 {
                    return Err(der_fail("truncated", start));
                }
                if c & 0x80 == 0 {
                    break;
                }
            }
            if num < 31 {
                return Err(der_fail("non-minimal tag", start));
            }
        }
        if off >= end {
            return Err(der_fail("truncated", start));
        }
        let mut l = b[off] as usize;
        off += 1;
        if l == 0x80 {
            return Err(der_fail("indefinite length", start));
        }
        if l & 0x80 != 0 {
            let n = l & 0x7f;
            if n > 4 || off + n > end {
                return Err(der_fail("truncated", start));
            }
            if b[off] == 0 {
                return Err(der_fail("non-minimal length", start));
            }
            l = 0;
            for i in 0..n {
                l = (l << 8) | b[off + i] as usize;
            }
            off += n;
            if l < 0x80 {
                return Err(der_fail("non-minimal length", start));
            }
        }
        if l > end - off {
            return Err(der_fail("truncated", start));
        }
        let constructed = tag & 0x20 != 0;
        let universal = tag & 0xc0 == 0;
        let number = tag & 0x1f;
        if universal && constructed && UNIVERSAL_PRIMITIVE.contains(&number) {
            return Err(der_fail("constructed primitive type", start));
        }
        if universal && !constructed {
            let v = &b[off..off + l];
            if number == 1 && (l != 1 || (v[0] != 0x00 && v[0] != 0xff)) {
                return Err(der_fail("invalid BOOLEAN", start));
            }
            if number == 2 || number == 10 {
                if l == 0 {
                    return Err(der_fail("invalid INTEGER", start));
                }
                if l > 1 && ((v[0] == 0x00 && v[1] < 0x80) || (v[0] == 0xff && v[1] >= 0x80)) {
                    return Err(der_fail("non-minimal INTEGER", start));
                }
            }
        }
        if constructed {
            if depth + 1 > MAX_DER_DEPTH {
                return Err(der_fail("nesting too deep", start));
            }
            der_walk(b, off, off + l, depth + 1)?;
            if tag == 0x31 {
                let mut prev: Option<&[u8]> = None;
                let mut p = off;
                while p < off + l {
                    let nxt = der_element_end(b, p);
                    let cur = &b[p..nxt];
                    if let Some(pv) = prev {
                        if pv > cur {
                            return Err(der_fail("SET OF not sorted", start));
                        }
                    }
                    prev = Some(cur);
                    p = nxt;
                }
            }
        }
        off += l;
    }
    Ok(())
}

pub(crate) fn assert_strict_der(b: &[u8]) -> Result<(), VErr> {
    if b.is_empty() {
        return Err(der_fail("truncated", 0));
    }
    der_walk(b, 0, b.len(), 0)?;
    let end = der_element_end(b, 0);
    if end != b.len() {
        return Err(der_fail("trailing bytes", end));
    }
    Ok(())
}

// ── DER reader (borrowing views into the received bytes) ────────────────────

pub(crate) const CLASS_UNIVERSAL: u8 = 0;
pub(crate) const CLASS_CONTEXT: u8 = 2;

pub(crate) const T_BOOLEAN: u32 = 1;
pub(crate) const T_INTEGER: u32 = 2;
pub(crate) const T_BIT_STRING: u32 = 3;
pub(crate) const T_OCTET_STRING: u32 = 4;
pub(crate) const T_OID: u32 = 6;
pub(crate) const T_ENUMERATED: u32 = 10;
pub(crate) const T_UTC_TIME: u32 = 23;
pub(crate) const T_GENERALIZED_TIME: u32 = 24;
pub(crate) const T_SEQUENCE: u32 = 16;
pub(crate) const T_SET: u32 = 17;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Node<'a> {
    pub full: &'a [u8],
    pub body: &'a [u8],
    pub class: u8,
    pub constructed: bool,
    pub tag: u32,
}

fn read_tlv<'a>(b: &'a [u8], start: usize, what: &str) -> Result<(Node<'a>, usize), VErr> {
    let bad = || verr!("{what}: malformed DER");
    let mut p = start;
    let first = *b.get(p).ok_or_else(bad)?;
    p += 1;
    let mut tag = (first & 0x1f) as u32;
    if tag == 0x1f {
        tag = 0;
        loop {
            let c = *b.get(p).ok_or_else(bad)?;
            p += 1;
            if tag > 1 << 24 {
                return Err(bad());
            }
            tag = (tag << 7) | (c & 0x7f) as u32;
            if c & 0x80 == 0 {
                break;
            }
        }
    }
    let l0 = *b.get(p).ok_or_else(bad)? as usize;
    p += 1;
    let len = if l0 & 0x80 == 0 {
        l0
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 || p + n > b.len() {
            return Err(bad());
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | b[p + i] as usize;
        }
        p += n;
        l
    };
    if len > b.len() - p {
        return Err(bad());
    }
    let node = Node {
        full: &b[start..p + len],
        body: &b[p..p + len],
        class: first >> 6,
        constructed: first & 0x20 != 0,
        tag,
    };
    Ok((node, p + len))
}

/// Exactly one DER element spanning `b`.
pub(crate) fn read_one<'a>(b: &'a [u8], what: &str) -> Result<Node<'a>, VErr> {
    let (n, end) = read_tlv(b, 0, what)?;
    if end != b.len() {
        return Err(verr!("{what}: trailing data after DER element"));
    }
    Ok(n)
}

impl<'a> Node<'a> {
    pub fn is_univ(&self, tag: u32) -> bool {
        self.class == CLASS_UNIVERSAL && self.tag == tag
    }

    pub fn is_ctx(&self, tag: u32) -> bool {
        self.class == CLASS_CONTEXT && self.tag == tag
    }

    pub fn children(&self, what: &str) -> Result<Vec<Node<'a>>, VErr> {
        if !self.constructed {
            return Err(verr!("{what}: expected a constructed element"));
        }
        let mut out = Vec::new();
        let mut p = 0;
        while p < self.body.len() {
            let (n, next) = read_tlv(self.body, p, what)?;
            out.push(n);
            p = next;
        }
        Ok(out)
    }

    pub fn seq(&self, what: &str) -> Result<Vec<Node<'a>>, VErr> {
        if !self.is_univ(T_SEQUENCE) || !self.constructed {
            return Err(verr!("{what}: unexpected ASN.1 element"));
        }
        self.children(what)
    }

    pub fn set(&self, what: &str) -> Result<Vec<Node<'a>>, VErr> {
        if !self.is_univ(T_SET) || !self.constructed {
            return Err(verr!("{what}: unexpected ASN.1 element"));
        }
        self.children(what)
    }

    pub fn oid(&self, what: &str) -> Result<String, VErr> {
        if !self.is_univ(T_OID) || self.constructed {
            return Err(verr!("{what}: expected OBJECT IDENTIFIER"));
        }
        decode_oid(self.body).ok_or_else(|| verr!("{what}: invalid OBJECT IDENTIFIER"))
    }

    /// Content octets of an INTEGER (two's complement, big-endian).
    pub fn int(&self, what: &str) -> Result<&'a [u8], VErr> {
        if !self.is_univ(T_INTEGER) || self.constructed || self.body.is_empty() {
            return Err(verr!("{what}: expected INTEGER"));
        }
        Ok(self.body)
    }

    pub fn octets(&self, what: &str) -> Result<&'a [u8], VErr> {
        if !self.is_univ(T_OCTET_STRING) || self.constructed {
            return Err(verr!("{what}: expected OCTET STRING"));
        }
        Ok(self.body)
    }

    /// Payload of a BIT STRING (unused-bits octet must be 0).
    pub fn bits(&self, what: &str) -> Result<&'a [u8], VErr> {
        if !self.is_univ(T_BIT_STRING) || self.constructed || self.body.is_empty() || self.body[0] != 0 {
            return Err(verr!("{what}: expected BIT STRING"));
        }
        Ok(&self.body[1..])
    }

    pub fn boolean(&self, what: &str) -> Result<bool, VErr> {
        if self.constructed || self.body.len() != 1 {
            return Err(verr!("{what}: expected BOOLEAN"));
        }
        Ok(self.body[0] != 0)
    }

    pub fn alg_oid(&self, what: &str) -> Result<String, VErr> {
        let kids = self.seq(what)?;
        if kids.is_empty() || kids.len() > 2 {
            return Err(verr!("{what}: malformed AlgorithmIdentifier"));
        }
        kids[0].oid(what)
    }

    /// Single inner element of an EXPLICIT context tag.
    pub fn explicit(&self, what: &str) -> Result<Node<'a>, VErr> {
        let kids = self.children(what)?;
        if kids.len() != 1 {
            return Err(verr!("{what}: malformed explicit tag"));
        }
        Ok(kids[0])
    }
}

/// Bit `i` (0 = most significant bit of the first payload octet) of a BIT STRING payload.
pub(crate) fn bit_at(payload: &[u8], i: usize) -> bool {
    payload.get(i / 8).is_some_and(|b| b & (0x80 >> (i % 8)) != 0)
}

pub(crate) fn decode_oid(b: &[u8]) -> Option<String> {
    if b.is_empty() || b[b.len() - 1] & 0x80 != 0 {
        return None;
    }
    let mut arcs: Vec<u128> = Vec::new();
    let mut v: u128 = 0;
    let mut started = false;
    for &c in b {
        if !started && c == 0x80 {
            return None;
        }
        started = true;
        if v >> 120 != 0 {
            return None;
        }
        v = (v << 7) | (c & 0x7f) as u128;
        if c & 0x80 == 0 {
            arcs.push(v);
            v = 0;
            started = false;
        }
    }
    let first = arcs[0];
    let (a, b0) = if first < 40 {
        (0, first)
    } else if first < 80 {
        (1, first - 40)
    } else {
        (2, first - 80)
    };
    let mut s = format!("{a}.{b0}");
    for x in &arcs[1..] {
        s.push('.');
        s.push_str(&x.to_string());
    }
    Some(s)
}

// ── Integers ────────────────────────────────────────────────────────────────

/// (negative, magnitude without leading zeros) of a two's-complement INTEGER.
pub(crate) fn int_canon(b: &[u8]) -> (bool, Vec<u8>) {
    let neg = b.first().is_some_and(|x| x & 0x80 != 0);
    let mut mag: Vec<u8> = if neg {
        let mut v: Vec<u8> = b.iter().map(|x| !x).collect();
        for x in v.iter_mut().rev() {
            let (r, carry) = x.overflowing_add(1);
            *x = r;
            if !carry {
                break;
            }
        }
        v
    } else {
        b.to_vec()
    };
    let nz = mag.iter().position(|&x| x != 0).unwrap_or(mag.len());
    mag.drain(..nz);
    (neg && !mag.is_empty(), mag)
}

pub(crate) fn mag_hex(mag: &[u8]) -> String {
    let h = hex::encode(mag);
    let t = h.trim_start_matches('0');
    if t.is_empty() {
        "0".into()
    } else {
        t.into()
    }
}

/// Lower-case hex of an INTEGER, "-" prefixed when negative.
pub(crate) fn int_hex(b: &[u8]) -> String {
    let (neg, mag) = int_canon(b);
    if neg {
        format!("-{}", mag_hex(&mag))
    } else {
        mag_hex(&mag)
    }
}

pub(crate) fn int_eq(a: &[u8], b: &[u8]) -> bool {
    int_canon(a) == int_canon(b)
}

// ── DER writer ──────────────────────────────────────────────────────────────

pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes: Vec<u8> = n.to_be_bytes().iter().copied().skip_while(|&x| x == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(content);
    out
}

pub(crate) fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// DER INTEGER from an unsigned big-endian magnitude.
pub(crate) fn enc_uint(mag: &[u8]) -> Vec<u8> {
    let nz = mag.iter().position(|&x| x != 0).unwrap_or(mag.len());
    let mut c = mag[nz..].to_vec();
    if c.is_empty() || c[0] & 0x80 != 0 {
        c.insert(0, 0);
    }
    tlv(0x02, &c)
}

/// DER OBJECT IDENTIFIER from dotted notation, validating the arcs.
pub(crate) fn enc_oid(dotted: &str) -> Result<Vec<u8>, String> {
    let parts: Vec<&str> = dotted.split('.').collect();
    if parts.len() < 2 {
        return Err("too few arcs".into());
    }
    let mut arcs = Vec::with_capacity(parts.len());
    for p in &parts {
        if p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit()) || (p.len() > 1 && p.starts_with('0')) {
            return Err(format!("invalid arc {p:?}"));
        }
        arcs.push(p.parse::<u64>().map_err(|_| format!("invalid arc {p:?}"))?);
    }
    if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) {
        return Err("invalid first arcs".into());
    }
    let mut body = Vec::new();
    let mut push = |mut v: u64| {
        let mut tmp = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v > 0 {
            tmp.push(0x80 | (v & 0x7f) as u8);
            v >>= 7;
        }
        tmp.reverse();
        body.extend_from_slice(&tmp);
    };
    push(arcs[0] * 40 + arcs[1]);
    for &a in &arcs[2..] {
        push(a);
    }
    Ok(tlv(0x06, &body))
}

// ── Hashes ──────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

pub(crate) enum Hasher {
    S256(sha2::Sha256),
    S384(sha2::Sha384),
    S512(sha2::Sha512),
}

impl Hasher {
    pub fn update(&mut self, b: &[u8]) {
        match self {
            Hasher::S256(h) => h.update(b),
            Hasher::S384(h) => h.update(b),
            Hasher::S512(h) => h.update(b),
        }
    }

    pub fn finish(self) -> Vec<u8> {
        match self {
            Hasher::S256(h) => h.finalize().to_vec(),
            Hasher::S384(h) => h.finalize().to_vec(),
            Hasher::S512(h) => h.finalize().to_vec(),
        }
    }
}

impl Hash {
    pub fn by_name(name: &str) -> Option<Hash> {
        match name.to_ascii_lowercase().as_str() {
            "sha256" => Some(Hash::Sha256),
            "sha384" => Some(Hash::Sha384),
            "sha512" => Some(Hash::Sha512),
            _ => None,
        }
    }

    pub fn by_oid(oid: &str) -> Option<Hash> {
        match oid {
            OID_SHA256 => Some(Hash::Sha256),
            OID_SHA384 => Some(Hash::Sha384),
            OID_SHA512 => Some(Hash::Sha512),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Hash::Sha256 => "sha256",
            Hash::Sha384 => "sha384",
            Hash::Sha512 => "sha512",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Hash::Sha256 => "SHA-256",
            Hash::Sha384 => "SHA-384",
            Hash::Sha512 => "SHA-512",
        }
    }

    pub fn oid(self) -> &'static str {
        match self {
            Hash::Sha256 => OID_SHA256,
            Hash::Sha384 => OID_SHA384,
            Hash::Sha512 => OID_SHA512,
        }
    }

    pub fn size(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    pub fn hasher(self) -> Hasher {
        match self {
            Hash::Sha256 => Hasher::S256(sha2::Sha256::new()),
            Hash::Sha384 => Hasher::S384(sha2::Sha384::new()),
            Hash::Sha512 => Hasher::S512(sha2::Sha512::new()),
        }
    }

    pub fn digest(self, b: &[u8]) -> Vec<u8> {
        let mut h = self.hasher();
        h.update(b);
        h.finish()
    }
}

pub(crate) fn sha1(b: &[u8]) -> Vec<u8> {
    use sha1::Digest as _;
    sha1::Sha1::digest(b).to_vec()
}

/// Exactly one of data / stream / digest; the stream is read to EOF and never closed by the SDK.
pub(crate) fn hash_input(
    data: Option<&[u8]>,
    stream: Option<&mut dyn Read>,
    digest: Option<&[u8]>,
    h: Hash,
) -> std::io::Result<Vec<u8>> {
    if let Some(d) = digest {
        return Ok(d.to_vec());
    }
    let mut x = h.hasher();
    if let Some(d) = data {
        x.update(d);
    } else if let Some(s) = stream {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            x.update(&buf[..n]);
        }
    }
    Ok(x.finish())
}

// ── Times ───────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Time {
    pub secs: i64,
    pub nanos: u32,
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        _ => 28,
    }
}

impl Time {
    pub fn now() -> Time {
        let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        Time {
            secs: d.as_secs() as i64,
            nanos: d.subsec_nanos(),
        }
    }

    pub fn add_secs(self, s: i64) -> Time {
        Time {
            secs: self.secs + s,
            nanos: self.nanos,
        }
    }

    fn from_parts(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> Option<Time> {
        if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || h > 23 || mi > 59 || s > 59 {
            return None;
        }
        Some(Time {
            secs: days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s,
            nanos: 0,
        })
    }

    fn fields(&self) -> (i64, i64, i64, i64, i64, i64) {
        let days = self.secs.div_euclid(86400);
        let rem = self.secs.rem_euclid(86400);
        let (y, m, d) = civil_from_days(days);
        (y, m, d, rem / 3600, rem % 3600 / 60, rem % 60)
    }

    pub fn fmt_millis(&self) -> String {
        let (y, m, d, h, mi, s) = self.fields();
        format!(
            "{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{:03}Z",
            self.nanos / 1_000_000
        )
    }

    pub fn fmt_seconds(&self) -> String {
        let (y, m, d, h, mi, s) = self.fields();
        format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
    }
}

fn digits(s: &[u8]) -> Option<i64> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse().ok()
}

fn parse_fraction(f: &[u8]) -> u32 {
    let mut n: u32 = 0;
    for i in 0..9 {
        n = n * 10 + f.get(i).map_or(0, |c| (c - b'0') as u32);
    }
    n
}

/// UTCTime / GeneralizedTime as used in certificates, CRLs and OCSP (UTC "Z" only).
pub(crate) fn parse_time(n: &Node, what: &str) -> Result<Time, VErr> {
    let s = n.body;
    let bad = || verr!("{what}: invalid time");
    if n.constructed || s.last() != Some(&b'Z') {
        return Err(bad());
    }
    let core = &s[..s.len() - 1];
    if n.is_univ(T_UTC_TIME) {
        if core.len() != 12 {
            return Err(bad());
        }
        let yy = digits(&core[0..2]).ok_or_else(bad)?;
        let y = if yy < 50 { 2000 + yy } else { 1900 + yy };
        let f: Vec<i64> = (1..6)
            .map(|i| digits(&core[2 * i..2 * i + 2]))
            .collect::<Option<_>>()
            .ok_or_else(bad)?;
        return Time::from_parts(y, f[0], f[1], f[2], f[3], f[4]).ok_or_else(bad);
    }
    if n.is_univ(T_GENERALIZED_TIME) {
        if core.len() < 14 {
            return Err(bad());
        }
        let y = digits(&core[0..4]).ok_or_else(bad)?;
        let f: Vec<i64> = (0..5)
            .map(|i| digits(&core[4 + 2 * i..6 + 2 * i]))
            .collect::<Option<_>>()
            .ok_or_else(bad)?;
        let mut t = Time::from_parts(y, f[0], f[1], f[2], f[3], f[4]).ok_or_else(bad)?;
        if core.len() > 14 {
            if core[14] != b'.' || core.len() == 15 || !core[15..].iter().all(u8::is_ascii_digit) {
                return Err(bad());
            }
            t.nanos = parse_fraction(&core[15..]);
        }
        return Ok(t);
    }
    Err(bad())
}

/// TSTInfo.genTime: `^\d{14}(\.\d*[1-9])?Z$` with a valid calendar date.
pub(crate) fn parse_gen_time(n: &Node) -> Result<Time, VErr> {
    if !n.is_univ(T_GENERALIZED_TIME) || n.constructed {
        return Err(verr!("TSTInfo.genTime: expected GeneralizedTime"));
    }
    let s = n.body;
    let text = String::from_utf8_lossy(s);
    let n = s.len();
    let canonical = n >= 15
        && s[..14].iter().all(u8::is_ascii_digit)
        && s[n - 1] == b'Z'
        && (n == 15 || (s[14] == b'.' && n >= 17 && s[15..n - 1].iter().all(u8::is_ascii_digit) && s[n - 2] != b'0'));
    if !canonical {
        return Err(verr!(
            "Non-canonical genTime (must be YYYYMMDDHHMMSS[.f]Z without trailing zeros): {text:?}"
        ));
    }
    let f: Vec<i64> = (0..6)
        .map(|i| {
            if i == 0 {
                digits(&s[0..4])
            } else {
                digits(&s[2 + 2 * i..4 + 2 * i])
            }
        })
        .collect::<Option<_>>()
        .ok_or_else(|| verr!("Invalid calendar date in genTime {text:?}"))?;
    let mut t = Time::from_parts(f[0], f[1], f[2], f[3], f[4], f[5])
        .ok_or_else(|| verr!("Invalid calendar date in genTime {text:?}"))?;
    if s.len() > 15 {
        t.nanos = parse_fraction(&s[15..s.len() - 1]);
    }
    Ok(t)
}

// ── PEM ─────────────────────────────────────────────────────────────────────

/// Decoded payloads of all `-----BEGIN <label>-----` blocks.
pub(crate) fn pem_blocks(data: &[u8], label: &str) -> Result<Vec<Vec<u8>>, String> {
    let text = String::from_utf8_lossy(data);
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut rest: &str = &text;
    while let Some(i) = rest.find(&begin) {
        let after = &rest[i + begin.len()..];
        let j = after.find(&end).ok_or("unterminated PEM block")?;
        let b64: String = after[..j].chars().filter(|c| !c.is_whitespace()).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| format!("invalid PEM base64: {e}"))?;
        out.push(der);
        rest = &after[j + end.len()..];
    }
    Ok(out)
}

pub(crate) fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

// ── RFC 3161 / CMS structures ───────────────────────────────────────────────

pub(crate) fn pki_status_name(s: i64) -> String {
    match s {
        0 => "granted".into(),
        1 => "grantedWithMods".into(),
        2 => "rejection".into(),
        3 => "waiting".into(),
        4 => "revocationWarning".into(),
        5 => "revocationNotification".into(),
        _ => format!("status({s})"),
    }
}

const FAIL_INFO_BITS: [(usize, &str); 8] = [
    (0, "badAlg"),
    (2, "badRequest"),
    (5, "badDataFormat"),
    (14, "timeNotAvailable"),
    (15, "unacceptedPolicy"),
    (16, "unacceptedExtension"),
    (17, "addInfoNotAvailable"),
    (25, "systemFailure"),
];

pub(crate) struct TimeStampResp<'a> {
    pub status: i64,
    pub status_text: Vec<String>,
    pub fail_info: Vec<&'static str>,
    pub token: Option<&'a [u8]>,
}

fn small_int(b: &[u8]) -> i64 {
    let (neg, mag) = int_canon(b);
    if mag.len() > 7 {
        return if neg { i64::MIN } else { i64::MAX };
    }
    let v = mag.iter().fold(0i64, |a, &x| (a << 8) | x as i64);
    if neg {
        -v
    } else {
        v
    }
}

pub(crate) fn parse_time_stamp_resp(b: &[u8]) -> Result<TimeStampResp<'_>, VErr> {
    let top = read_one(b, "TimeStampResp")?;
    let kids = top.seq("TimeStampResp")?;
    if kids.is_empty() || kids.len() > 2 {
        return Err(verr!("TimeStampResp: unexpected number of fields"));
    }
    let si = kids[0].seq("PKIStatusInfo")?;
    if si.is_empty() {
        return Err(verr!("PKIStatusInfo: malformed"));
    }
    let mut out = TimeStampResp {
        status: small_int(si[0].int("PKIStatusInfo.status")?),
        status_text: Vec::new(),
        fail_info: Vec::new(),
        token: None,
    };
    for n in &si[1..] {
        if n.is_univ(T_SEQUENCE) {
            for s in n.children("PKIFreeText")? {
                out.status_text.push(String::from_utf8_lossy(s.body).into_owned());
            }
        } else if n.is_univ(T_BIT_STRING) && !n.constructed && !n.body.is_empty() {
            let payload = &n.body[1..];
            for (bit, name) in FAIL_INFO_BITS {
                if bit_at(payload, bit) {
                    out.fail_info.push(name);
                }
            }
        } else {
            return Err(verr!("PKIStatusInfo: unexpected field"));
        }
    }
    if kids.len() == 2 {
        if !kids[1].is_univ(T_SEQUENCE) {
            return Err(verr!("timeStampToken: unexpected ASN.1 element"));
        }
        out.token = Some(kids[1].full);
    }
    Ok(out)
}

pub(crate) struct CmsAttr<'a> {
    pub typ: String,
    pub values: Vec<Node<'a>>,
}

pub(crate) struct SignerInfo<'a> {
    pub sid_issuer: Option<&'a [u8]>,
    pub sid_serial: Option<&'a [u8]>,
    pub sid_ski: Option<&'a [u8]>,
    pub digest_alg: String,
    /// signedAttrs re-tagged as SET (0x31), otherwise the exact received bytes.
    pub signed_attrs: Option<Vec<u8>>,
    pub attrs: Vec<CmsAttr<'a>>,
    pub sig_alg: String,
    pub signature: &'a [u8],
}

pub(crate) fn parse_signer_info<'a>(v: &Node<'a>) -> Result<SignerInfo<'a>, VErr> {
    let kids = v.seq("SignerInfo")?;
    let mut it = kids.iter().peekable();
    let ver = it.next().ok_or_else(|| verr!("SignerInfo: missing fields"))?;
    ver.int("SignerInfo.version")?;
    let sid = it.next().ok_or_else(|| verr!("SignerInfo: missing fields"))?;
    let mut si = SignerInfo {
        sid_issuer: None,
        sid_serial: None,
        sid_ski: None,
        digest_alg: String::new(),
        signed_attrs: None,
        attrs: Vec::new(),
        sig_alg: String::new(),
        signature: &[],
    };
    if sid.is_univ(T_SEQUENCE) && sid.constructed {
        let s = sid.children("IssuerAndSerialNumber")?;
        if s.len() != 2 || !s[0].is_univ(T_SEQUENCE) {
            return Err(verr!("IssuerAndSerialNumber: malformed"));
        }
        si.sid_issuer = Some(s[0].full);
        si.sid_serial = Some(s[1].int("IssuerAndSerialNumber.serialNumber")?);
    } else if sid.is_ctx(0) && !sid.constructed {
        si.sid_ski = Some(sid.body);
    } else {
        return Err(verr!("Unsupported SignerIdentifier type"));
    }
    let d = it.next().ok_or_else(|| verr!("SignerInfo: missing fields"))?;
    si.digest_alg = d.alg_oid("SignerInfo.digestAlgorithm")?;
    if let Some(sa) = it.peek().filter(|n| n.is_ctx(0)).copied() {
        it.next();
        if !sa.constructed {
            return Err(verr!("SignerInfo.signedAttrs: expected constructed [0]"));
        }
        let mut set = sa.full.to_vec();
        set[0] = 0x31;
        si.signed_attrs = Some(set);
        for a in sa.children("signedAttrs")? {
            let ak = a.seq("Attribute")?;
            if ak.len() != 2 {
                return Err(verr!("Attribute: malformed"));
            }
            si.attrs.push(CmsAttr {
                typ: ak[0].oid("Attribute.type")?,
                values: ak[1].set("Attribute.values")?,
            });
        }
    }
    let sa = it
        .next()
        .ok_or_else(|| verr!("SignerInfo: missing signatureAlgorithm"))?;
    si.sig_alg = sa.alg_oid("SignerInfo.signatureAlgorithm")?;
    let sig = it.next().ok_or_else(|| verr!("SignerInfo: missing signature"))?;
    si.signature = sig.octets("SignerInfo.signature")?;
    if it.peek().is_some_and(|n| n.is_ctx(1)) {
        it.next();
    }
    if it.next().is_some() {
        return Err(verr!("SignerInfo: unexpected trailing fields"));
    }
    Ok(si)
}

pub(crate) struct SignedData<'a> {
    pub e_content_type: String,
    pub e_content: Option<&'a [u8]>,
    pub certificates: Vec<&'a [u8]>,
    pub signer_infos: Vec<Node<'a>>,
}

pub(crate) fn parse_signed_data(der: &[u8]) -> Result<SignedData<'_>, VErr> {
    let ci = read_one(der, "ContentInfo")?;
    let ck = ci.seq("ContentInfo")?;
    if ck.len() != 2 {
        return Err(verr!("ContentInfo: unexpected number of fields"));
    }
    let ct = ck[0].oid("ContentInfo.contentType")?;
    if ct != OID_SIGNED_DATA {
        return Err(verr!("Token content is not CMS SignedData ({ct})"));
    }
    if !ck[1].is_ctx(0) || !ck[1].constructed {
        return Err(verr!("ContentInfo.content: expected [0]"));
    }
    let wrapped = ck[1].children("ContentInfo.content")?;
    if wrapped.len() != 1 {
        return Err(verr!("ContentInfo.content: malformed"));
    }
    let kids = wrapped[0].seq("SignedData")?;
    if kids.len() < 4 {
        return Err(verr!("SignedData: missing fields"));
    }
    kids[0].int("SignedData.version")?;
    kids[1].set("SignedData.digestAlgorithms")?;
    let encap = kids[2].seq("EncapsulatedContentInfo")?;
    if encap.is_empty() || encap.len() > 2 {
        return Err(verr!("EncapsulatedContentInfo: malformed"));
    }
    let mut out = SignedData {
        e_content_type: encap[0].oid("eContentType")?,
        e_content: None,
        certificates: Vec::new(),
        signer_infos: Vec::new(),
    };
    if encap.len() == 2 {
        if !encap[1].is_ctx(0) || !encap[1].constructed {
            return Err(verr!("eContent: expected [0]"));
        }
        let inner = encap[1].children("eContent")?;
        if inner.len() != 1 {
            return Err(verr!("eContent: malformed"));
        }
        out.e_content = Some(inner[0].octets("eContent")?);
    }
    let mut i = 3;
    if i < kids.len() && kids[i].is_ctx(0) {
        if !kids[i].constructed {
            return Err(verr!("SignedData.certificates: expected constructed [0]"));
        }
        for c in kids[i].children("SignedData.certificates")? {
            if c.is_univ(T_SEQUENCE) && c.constructed {
                out.certificates.push(c.full);
            }
        }
        i += 1;
    }
    if i < kids.len() && kids[i].is_ctx(1) {
        i += 1;
    }
    if i != kids.len() - 1 {
        return Err(verr!("SignedData: unexpected trailing fields"));
    }
    out.signer_infos = kids[i].set("SignedData.signerInfos")?;
    Ok(out)
}

#[derive(Default)]
pub(crate) struct Accuracy {
    pub seconds: i64,
    pub millis: i64,
    pub micros: i64,
}

pub(crate) struct TstInfo<'a> {
    pub version: i64,
    pub policy: String,
    pub imprint_alg: String,
    pub hashed_message: &'a [u8],
    pub serial: &'a [u8],
    pub gen_time: Time,
    pub accuracy: Option<Accuracy>,
    pub nonce: Option<&'a [u8]>,
}

pub(crate) fn parse_tst_info(der: &[u8]) -> Result<TstInfo<'_>, VErr> {
    let top = read_one(der, "TSTInfo")?;
    let kids = top.seq("TSTInfo")?;
    if kids.len() < 5 {
        return Err(verr!("TSTInfo: missing mandatory fields"));
    }
    let mi = kids[2].seq("TSTInfo.messageImprint")?;
    if mi.len() != 2 {
        return Err(verr!("TSTInfo.messageImprint: malformed"));
    }
    let mut t = TstInfo {
        version: small_int(kids[0].int("TSTInfo.version")?),
        policy: kids[1].oid("TSTInfo.policy")?,
        imprint_alg: mi[0].alg_oid("messageImprint.hashAlgorithm")?,
        hashed_message: mi[1].octets("messageImprint.hashedMessage")?,
        serial: kids[3].int("TSTInfo.serialNumber")?,
        gen_time: parse_gen_time(&kids[4])?,
        accuracy: None,
        nonce: None,
    };
    let mut stage = 0;
    for n in &kids[5..] {
        let s;
        if n.is_univ(T_SEQUENCE) && n.constructed {
            s = 1;
            let mut acc = Accuracy::default();
            for p in n.children("TSTInfo.accuracy")? {
                if p.body.is_empty() {
                    return Err(verr!("accuracy: empty INTEGER"));
                }
                let x = small_int(p.body);
                if p.is_univ(T_INTEGER) {
                    acc.seconds = x;
                } else if p.is_ctx(0) && !p.constructed {
                    acc.millis = x;
                } else if p.is_ctx(1) && !p.constructed {
                    acc.micros = x;
                } else {
                    return Err(verr!("TSTInfo.accuracy: unexpected field"));
                }
            }
            t.accuracy = Some(acc);
        } else if n.is_univ(T_BOOLEAN) {
            s = 2;
        } else if n.is_univ(T_INTEGER) {
            s = 3;
            t.nonce = Some(n.int("TSTInfo.nonce")?);
        } else if n.is_ctx(0) {
            s = 4;
        } else if n.is_ctx(1) {
            s = 5;
        } else {
            return Err(verr!("TSTInfo: unexpected optional field"));
        }
        if s <= stage {
            return Err(verr!("TSTInfo: duplicated or out-of-order optional field"));
        }
        stage = s;
    }
    Ok(t)
}

pub(crate) fn format_accuracy(a: &Option<Accuracy>) -> String {
    let Some(a) = a else { return "unspecified".into() };
    let mut parts = Vec::new();
    if a.seconds > 0 {
        parts.push(format!("{}s", a.seconds));
    }
    if a.millis > 0 {
        parts.push(format!("{}ms", a.millis));
    }
    if a.micros > 0 {
        parts.push(format!("{}us", a.micros));
    }
    if parts.is_empty() {
        "unspecified".into()
    } else {
        parts.join(" ")
    }
}

// ── X.509 Name → RFC 4514 (§10) ─────────────────────────────────────────────

fn short_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.6" => "C",
        "2.5.4.9" => "STREET",
        "0.9.2342.19200300.100.1.25" => "DC",
        "0.9.2342.19200300.100.1.1" => "UID",
        _ => return None,
    })
}

fn decode_directory_string(v: &Node) -> Option<String> {
    if v.class != CLASS_UNIVERSAL || v.constructed {
        return None;
    }
    match v.tag {
        12 => String::from_utf8(v.body.to_vec()).ok(),
        18 | 19 | 20 | 22 | 26 => Some(v.body.iter().map(|&c| c as char).collect()),
        30 if v.body.len().is_multiple_of(2) => {
            let u: Vec<u16> = v.body.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            String::from_utf16(&u).ok()
        }
        28 if v.body.len().is_multiple_of(4) => v
            .body
            .chunks(4)
            .map(|c| char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]])))
            .collect(),
        _ => None,
    }
}

fn escape_dn(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' | '"' | '+' | ',' | ';' | '<' | '>' => {
                out.push('\\');
                out.push(c);
            }
            '\0' => out.push_str("\\00"),
            _ => out.push(c),
        }
    }
    if out.starts_with(' ') || out.starts_with('#') {
        out.insert(0, '\\');
    }
    if out.ends_with(' ') && !out.ends_with("\\ ") {
        out.pop();
        out.push_str("\\ ");
    }
    out
}

pub(crate) fn rfc4514(name_der: &[u8]) -> Result<String, VErr> {
    let rdns = read_one(name_der, "Name")?.seq("Name")?;
    let mut out = Vec::with_capacity(rdns.len());
    for rdn in rdns.iter().rev() {
        let mut parts = Vec::new();
        for atv in rdn.set("RelativeDistinguishedName")? {
            let k = atv.seq("AttributeTypeAndValue")?;
            if k.len() != 2 {
                return Err(verr!("AttributeTypeAndValue: malformed"));
            }
            let oid = k[0].oid("AttributeType")?;
            let key = short_name(&oid).map(str::to_string).unwrap_or(oid);
            match decode_directory_string(&k[1]) {
                Some(s) => parts.push(format!("{key}={}", escape_dn(&s))),
                None => parts.push(format!("{key}=#{}", hex::encode(k[1].full))),
            }
        }
        out.push(parts.join("+"));
    }
    Ok(out.join(","))
}
