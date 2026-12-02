// Strict DER reader/writer and RFC 3161 / CMS structure parsing (zero-copy views over the received bytes)

import crypto from "node:crypto";
import {
  MAX_DER_DEPTH, OID_SHA256, OID_SHA384, OID_SHA512, OID_SIGNED_DATA,
  VerificationError, UsageError,
} from "./config.js";

export const TAG_BOOLEAN = 1;
export const TAG_INTEGER = 2;
export const TAG_BIT_STRING = 3;
export const TAG_OCTET_STRING = 4;
export const TAG_OID = 6;
export const TAG_ENUMERATED = 10;
export const TAG_SEQUENCE = 16;
export const TAG_SET = 17;
export const TAG_UTC_TIME = 23;
export const TAG_GENERALIZED_TIME = 24;

const CLASS_UNIVERSAL = 0;
const CLASS_CONTEXT = 2;

// ── Strict DER validation (docs/sdk-contract.md §6) ─────────────────────────

const UNIVERSAL_PRIMITIVE = new Set([1, 2, 3, 4, 5, 6, 9, 10, 12, 13, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30]);

function derFail(reason, offset) {
  return new VerificationError(`Non-DER encoding: ${reason} at offset ${offset}`);
}

function elementEnd(b, off) {
  let p = off + 1;
  if ((b[off] & 0x1f) === 0x1f) {
    while (b[p] & 0x80) p++;
    p++;
  }
  let len = b[p++];
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[p + i];
    p += n;
  }
  return p + len;
}

function checkSetOrder(b, off, end, start) {
  let prev = null;
  while (off < end) {
    const nxt = elementEnd(b, off);
    const cur = b.subarray(off, nxt);
    if (prev !== null && Buffer.compare(prev, cur) > 0) throw derFail("SET OF not sorted", start);
    prev = cur;
    off = nxt;
  }
}

function derWalk(b, off, end, depth) {
  while (off < end) {
    const start = off;
    const tag = b[off++];
    if ((tag & 0x1f) === 0x1f) {
      let first = true;
      let num = 0;
      for (;;) {
        if (off >= end) throw derFail("truncated", start);
        const c = b[off++];
        if (first && c === 0x80) throw derFail("non-minimal tag", start);
        first = false;
        num = num * 128 + (c & 0x7f);
        if (!(c & 0x80)) break;
      }
      if (num < 31) throw derFail("non-minimal tag", start);
    }
    if (off >= end) throw derFail("truncated", start);
    let len = b[off++];
    if (len === 0x80) throw derFail("indefinite length", start);
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n > 4 || off + n > end) throw derFail("truncated", start);
      if (b[off] === 0) throw derFail("non-minimal length", start);
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + b[off + i];
      off += n;
      if (len < 0x80) throw derFail("non-minimal length", start);
    }
    if (len > end - off) throw derFail("truncated", start);
    const constructed = (tag & 0x20) !== 0;
    const universal = (tag & 0xc0) === 0;
    const number = tag & 0x1f;
    if (universal && constructed && UNIVERSAL_PRIMITIVE.has(number)) throw derFail("constructed primitive type", start);
    if (universal && !constructed) {
      const v = b.subarray(off, off + len);
      if (number === 1 && (len !== 1 || (v[0] !== 0x00 && v[0] !== 0xff))) throw derFail("invalid BOOLEAN", start);
      if (number === 2 || number === 10) {
        if (len === 0) throw derFail("invalid INTEGER", start);
        if (len > 1 && ((v[0] === 0x00 && v[1] < 0x80) || (v[0] === 0xff && v[1] >= 0x80))) {
          throw derFail("non-minimal INTEGER", start);
        }
      }
    }
    if (constructed) {
      if (depth + 1 > MAX_DER_DEPTH) throw derFail("nesting too deep", start);
      derWalk(b, off, off + len, depth + 1);
      if (tag === 0x31) checkSetOrder(b, off, off + len, start);
    }
    off += len;
  }
}

export function assertStrictDer(b) {
  if (!b || b.length === 0) throw derFail("truncated", 0);
  derWalk(b, 0, b.length, 0);
  const end = elementEnd(b, 0);
  if (end !== b.length) throw derFail("trailing bytes", end);
}

// ── DER reader ──────────────────────────────────────────────────────────────

export class DerNode {
  constructor(buf, start, valStart, end, cls, constructed, tagNum) {
    this.buf = buf;
    this.start = start;
    this.valStart = valStart;
    this.end = end;
    this.cls = cls;
    this.constructed = constructed;
    this.tagNum = tagNum;
  }

  /** Exact TLV bytes as received. */
  get full() {
    return this.buf.subarray(this.start, this.end);
  }

  /** Exact content octets as received. */
  get value() {
    return this.buf.subarray(this.valStart, this.end);
  }

  isUniversal(tagNum) {
    return this.cls === CLASS_UNIVERSAL && this.tagNum === tagNum;
  }

  isContext(tagNum) {
    return this.cls === CLASS_CONTEXT && this.tagNum === tagNum;
  }

  children() {
    if (!this.constructed) throw new VerificationError("DER: expected a constructed element");
    const out = [];
    let p = this.valStart;
    while (p < this.end) {
      const child = derRead(this.buf, p, this.end);
      out.push(child);
      p = child.end;
    }
    return out;
  }
}

export function derRead(buf, offset, limit = buf.length) {
  if (offset + 2 > limit) throw new VerificationError("DER: truncated element");
  const b0 = buf[offset];
  let p = offset + 1;
  let tagNum = b0 & 0x1f;
  if (tagNum === 0x1f) {
    tagNum = 0;
    for (let n = 0; ; n++) {
      if (p >= limit || n >= 4) throw new VerificationError("DER: truncated or oversized tag");
      const b = buf[p++];
      if (n === 0 && b === 0x80) throw new VerificationError("DER: non-minimal tag encoding");
      tagNum = tagNum * 128 + (b & 0x7f);
      if ((b & 0x80) === 0) break;
    }
  }
  if (p >= limit) throw new VerificationError("DER: truncated length");
  const lb = buf[p++];
  let len;
  if (lb < 0x80) {
    len = lb;
  } else if (lb === 0x80) {
    throw new VerificationError("DER: indefinite-length (BER) encoding is not allowed");
  } else {
    const n = lb & 0x7f;
    if (n > 4 || p + n > limit) throw new VerificationError("DER: unsupported or truncated length");
    if (buf[p] === 0) throw new VerificationError("DER: non-minimal length encoding");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[p + i];
    p += n;
    if (len < 0x80) throw new VerificationError("DER: non-minimal length encoding");
  }
  const end = p + len;
  if (end > limit) throw new VerificationError("DER: element length exceeds enclosing data");
  return new DerNode(buf, offset, p, end, b0 >> 6, (b0 & 0x20) !== 0, tagNum);
}

/** Parse exactly one DER element spanning the whole buffer. */
export function derParse(buf, what) {
  if (!buf || buf.length === 0) throw new VerificationError(`${what}: empty input`);
  const node = derRead(buf, 0, buf.length);
  if (node.end !== buf.length) throw new VerificationError(`${what}: trailing data after DER element`);
  return node;
}

export function derExpect(node, tagNum, what) {
  const wantConstructed = tagNum === TAG_SEQUENCE || tagNum === TAG_SET;
  if (!node || !node.isUniversal(tagNum) || node.constructed !== wantConstructed) {
    throw new VerificationError(`${what}: unexpected ASN.1 element`);
  }
  return node;
}

export function derSequence(node, what) {
  return derExpect(node, TAG_SEQUENCE, what).children();
}

export function derOid(node, what = "OBJECT IDENTIFIER") {
  const bytes = derExpect(node, TAG_OID, what).value;
  if (bytes.length === 0) throw new VerificationError(`${what}: empty OID`);
  const arcs = [];
  let v = 0n;
  let arcStart = true;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (arcStart && b === 0x80) throw new VerificationError(`${what}: non-minimal OID encoding`);
    v = (v << 7n) | BigInt(b & 0x7f);
    arcStart = (b & 0x80) === 0;
    if (arcStart) {
      arcs.push(v);
      v = 0n;
    }
  }
  if (!arcStart) throw new VerificationError(`${what}: truncated OID`);
  const first = arcs[0];
  const head = first < 40n ? [0n, first] : first < 80n ? [1n, first - 40n] : [2n, first - 80n];
  return [...head, ...arcs.slice(1)].map(String).join(".");
}

function bigintFromTwosComplement(bytes) {
  if (bytes.length === 0) throw new VerificationError("INTEGER: empty encoding");
  let v = BigInt(`0x${Buffer.from(bytes).toString("hex")}`);
  if (bytes[0] & 0x80) v -= 1n << BigInt(bytes.length * 8);
  return v;
}

export function derInteger(node, what = "INTEGER") {
  return bigintFromTwosComplement(derExpect(node, TAG_INTEGER, what).value);
}

export function derEnumerated(node, what = "ENUMERATED") {
  return bigintFromTwosComplement(derExpect(node, TAG_ENUMERATED, what).value);
}

/** Decode the contents of an IMPLICIT-tagged INTEGER. */
export function derImplicitInteger(node, what) {
  if (!node || node.constructed) throw new VerificationError(`${what}: expected primitive INTEGER`);
  return bigintFromTwosComplement(node.value);
}

export function derBoolean(node, what = "BOOLEAN") {
  const v = derExpect(node, TAG_BOOLEAN, what).value;
  if (v.length !== 1) throw new VerificationError(`${what}: invalid BOOLEAN length`);
  return v[0] !== 0;
}

export function derBitString(node, what = "BIT STRING") {
  const v = derExpect(node, TAG_BIT_STRING, what).value;
  if (v.length === 0 || v[0] > 7 || (v.length === 1 && v[0] !== 0)) {
    throw new VerificationError(`${what}: invalid BIT STRING`);
  }
  return { unusedBits: v[0], bytes: v.subarray(1) };
}

export function derOctetString(node, what = "OCTET STRING") {
  return derExpect(node, TAG_OCTET_STRING, what).value;
}

export function bigintToHex(v) {
  return v < 0n ? `-${(-v).toString(16)}` : v.toString(16);
}

const GEN_TIME_RE = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d{1,9}))?Z$/;
const CANONICAL_GEN_TIME_RE = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d*[1-9]))?Z$/;
const UTC_TIME_RE = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/;

function makeUtcDate(year, month, day, hour, minute, second, ms, raw, what) {
  const d = new Date(0);
  d.setUTCFullYear(year, month - 1, day);
  d.setUTCHours(hour, minute, second, ms);
  if (
    d.getUTCFullYear() !== year || d.getUTCMonth() !== month - 1 || d.getUTCDate() !== day ||
    d.getUTCHours() !== hour || d.getUTCMinutes() !== minute || d.getUTCSeconds() !== second
  ) {
    throw new VerificationError(`Invalid calendar date in ${what}: ${JSON.stringify(raw)}`);
  }
  return d;
}

/** UTCTime / GeneralizedTime decoding (UTC "Z" only, fractional seconds truncated to ms). */
export function derTime(node, what) {
  if (!node || node.cls !== CLASS_UNIVERSAL || node.constructed ||
      (node.tagNum !== TAG_UTC_TIME && node.tagNum !== TAG_GENERALIZED_TIME)) {
    throw new VerificationError(`${what}: expected UTCTime or GeneralizedTime`);
  }
  const s = node.value.toString("latin1");
  if (node.tagNum === TAG_UTC_TIME) {
    const m = UTC_TIME_RE.exec(s);
    if (!m) throw new VerificationError(`Non-canonical UTCTime in ${what}: ${JSON.stringify(s)}`);
    const yy = Number(m[1]);
    return makeUtcDate(yy >= 50 ? 1900 + yy : 2000 + yy, +m[2], +m[3], +m[4], +m[5], +m[6], 0, s, what);
  }
  const m = GEN_TIME_RE.exec(s);
  if (!m) throw new VerificationError(`Non-canonical GeneralizedTime in ${what}: ${JSON.stringify(s)}`);
  const ms = m[7] ? Number(m[7].padEnd(3, "0").slice(0, 3)) : 0;
  return makeUtcDate(+m[1], +m[2], +m[3], +m[4], +m[5], +m[6], ms, s, what);
}

export function derGeneralizedTime(node, what) {
  if (!node || !node.isUniversal(TAG_GENERALIZED_TIME)) throw new VerificationError(`${what}: expected GeneralizedTime`);
  return derTime(node, what);
}

/** TSTInfo.genTime: YYYYMMDDHHMMSS[.f]Z without trailing zeros in the fraction. */
function derCanonicalGenTime(node) {
  if (!node || !node.isUniversal(TAG_GENERALIZED_TIME) || node.constructed) {
    throw new VerificationError("TSTInfo.genTime: expected GeneralizedTime");
  }
  const s = node.value.toString("latin1");
  const m = CANONICAL_GEN_TIME_RE.exec(s);
  if (!m) {
    throw new VerificationError(
      `Non-canonical genTime (must be YYYYMMDDHHMMSS[.f]Z without trailing zeros): ${JSON.stringify(s)}`);
  }
  const ms = m[7] ? Number(m[7].padEnd(3, "0").slice(0, 3)) : 0;
  return makeUtcDate(+m[1], +m[2], +m[3], +m[4], +m[5], +m[6], ms, s, "genTime");
}

export function parseAlgorithmIdentifier(node, what) {
  const kids = derSequence(node, what);
  if (kids.length < 1 || kids.length > 2) throw new VerificationError(`${what}: malformed AlgorithmIdentifier`);
  return derOid(kids[0], what);
}

// ── DER writer ──────────────────────────────────────────────────────────────

export function derEncode(tagByte, content) {
  const len = content.length;
  let header;
  if (len < 0x80) {
    header = Buffer.from([tagByte, len]);
  } else {
    const lenBytes = [];
    for (let l = len; l > 0; l = Math.floor(l / 256)) lenBytes.unshift(l & 0xff);
    header = Buffer.from([tagByte, 0x80 | lenBytes.length, ...lenBytes]);
  }
  return Buffer.concat([header, content]);
}

export function derEncodeSequence(...items) {
  return derEncode(0x30, Buffer.concat(items));
}

export const DER_NULL = Buffer.from([0x05, 0x00]);

const OID_STRING_RE = /^[0-2](\.(0|[1-9][0-9]*))+$/;

export function isValidOid(oid) {
  if (typeof oid !== "string" || !OID_STRING_RE.test(oid)) return false;
  const arcs = oid.split(".");
  return !(arcs[0] !== "2" && BigInt(arcs[1]) >= 40n);
}

export function derEncodeOid(oid) {
  if (!isValidOid(oid)) throw new UsageError(`Invalid OID "${oid}"`);
  const arcs = oid.split(".").map((a) => BigInt(a));
  const values = [arcs[0] * 40n + arcs[1], ...arcs.slice(2)];
  const out = [];
  for (const value of values) {
    const chunk = [Number(value & 0x7fn)];
    for (let v = value >> 7n; v > 0n; v >>= 7n) chunk.unshift(Number(v & 0x7fn) | 0x80);
    out.push(...chunk);
  }
  return derEncode(0x06, Buffer.from(out));
}

export function derEncodeInteger(value) {
  if (value < 0n) throw new RangeError("negative INTEGER encoding not supported");
  let hex = value.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  let bytes = Buffer.from(hex, "hex");
  if (bytes[0] & 0x80) bytes = Buffer.concat([Buffer.from([0]), bytes]);
  return derEncode(0x02, bytes);
}

// ── Byte / PEM / hashing helpers ────────────────────────────────────────────

export function isGiven(v) {
  return v !== undefined && v !== null;
}

export function isBytes(v) {
  return Buffer.isBuffer(v) || ArrayBuffer.isView(v) || v instanceof ArrayBuffer;
}

/** Convert a bytes-like value to a Buffer view (no copy). */
export function toBytes(v, what) {
  if (Buffer.isBuffer(v)) return v;
  if (ArrayBuffer.isView(v)) return Buffer.from(v.buffer, v.byteOffset, v.byteLength);
  if (v instanceof ArrayBuffer) return Buffer.from(v);
  throw new UsageError(`${what} must be a Buffer or Uint8Array`);
}

/** Return DER bytes: decode the first PEM block with one of `labels` if present, else the input as-is. */
export function pemOrDer(raw, labels) {
  const s = raw.toString("latin1");
  for (const label of labels) {
    const begin = `-----BEGIN ${label}-----`;
    const i = s.indexOf(begin);
    if (i === -1) continue;
    const j = s.indexOf(`-----END ${label}-----`, i + begin.length);
    if (j === -1) throw new Error(`PEM ${label} block has no END marker`);
    const b64 = s.slice(i + begin.length, j).replace(/\s+/g, "");
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) throw new Error(`PEM ${label} block is not valid base64`);
    return Buffer.from(b64, "base64");
  }
  return raw;
}

/** Every PEM block with `label`, in order. */
export function pemBlocks(raw, label) {
  const s = raw.toString("latin1");
  const re = new RegExp(`-----BEGIN ${label}-----([\\s\\S]*?)-----END ${label}-----`, "g");
  const out = [];
  for (const m of s.matchAll(re)) out.push(Buffer.from(m[1].replace(/\s+/g, ""), "base64"));
  return out;
}

export function timingSafeEq(a, b) {
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export const HASH_SPECS = {
  sha256: { name: "sha256", label: "SHA-256", oid: OID_SHA256, size: 32 },
  sha384: { name: "sha384", label: "SHA-384", oid: OID_SHA384, size: 48 },
  sha512: { name: "sha512", label: "SHA-512", oid: OID_SHA512, size: 64 },
};

export function hashSpecByName(name) {
  const key = String(name ?? "").trim().toLowerCase();
  return Object.prototype.hasOwnProperty.call(HASH_SPECS, key) ? HASH_SPECS[key] : null;
}

export function hashNameFromDigestOid(oid) {
  for (const spec of Object.values(HASH_SPECS)) if (spec.oid === oid) return spec.name;
  return null;
}

export function countInputs({ data, stream, digest }) {
  return [data, stream, digest].filter(isGiven).length;
}

/** Validate the input triple; returns an error message or null. */
export function checkInputs({ data, stream, digest }) {
  if (countInputs({ data, stream, digest }) !== 1) return "Specify exactly one of data, stream, or digest";
  if (isGiven(data) && !isBytes(data)) return "data must be a Buffer or Uint8Array";
  if (isGiven(digest) && !isBytes(digest)) return "digest must be a Buffer or Uint8Array";
  if (isGiven(stream) && typeof stream[Symbol.asyncIterator] !== "function" && typeof stream[Symbol.iterator] !== "function") {
    return "stream must be an (async) iterable of byte chunks";
  }
  return null;
}

/** Digest of exactly one of data / stream / digest. Streams are read to EOF chunk by chunk and never closed. */
export async function hashInput({ data, stream, digest }, hashName) {
  if (isGiven(digest)) return Buffer.from(toBytes(digest, "digest"));
  const hasher = crypto.createHash(hashName);
  if (isGiven(data)) {
    hasher.update(toBytes(data, "data"));
  } else {
    const it = typeof stream[Symbol.asyncIterator] === "function" ? stream[Symbol.asyncIterator]() : stream[Symbol.iterator]();
    for (;;) {
      const { done, value } = await it.next();
      if (done) break;
      hasher.update(typeof value === "string" ? Buffer.from(value, "utf8") : toBytes(value, "stream chunk"));
    }
  }
  return hasher.digest();
}

// ── RFC 3161 / CMS structure ────────────────────────────────────────────────

const PKI_STATUS_LABELS = {
  0: "granted", 1: "grantedWithMods", 2: "rejection",
  3: "waiting", 4: "revocationWarning", 5: "revocationNotification",
};

export function pkiStatusLabel(status) {
  return PKI_STATUS_LABELS[status] ?? `status(${status})`;
}

const FAIL_INFO_BITS = [
  [0, "badAlg"], [2, "badRequest"], [5, "badDataFormat"], [14, "timeNotAvailable"], [15, "unacceptedPolicy"],
  [16, "unacceptedExtension"], [17, "addInfoNotAvailable"], [25, "systemFailure"],
];

/** Parse a TimeStampResp; `token` is the exact timeStampToken TLV bytes (or null). */
export function parseTimeStampResp(buf) {
  const kids = derSequence(derParse(buf, "TimeStampResp"), "TimeStampResp");
  if (kids.length < 1 || kids.length > 2) throw new VerificationError("TimeStampResp: unexpected number of fields");
  const statusKids = derSequence(kids[0], "PKIStatusInfo");
  if (statusKids.length < 1) throw new VerificationError("PKIStatusInfo: missing status");
  const status = Number(derInteger(statusKids[0], "PKIStatusInfo.status"));
  const statusText = [];
  const failInfo = [];
  for (const n of statusKids.slice(1)) {
    if (n.isUniversal(TAG_SEQUENCE)) {
      for (const s of n.children()) statusText.push(s.value.toString("utf8"));
    } else if (n.isUniversal(TAG_BIT_STRING)) {
      const { bytes } = derBitString(n, "PKIStatusInfo.failInfo");
      for (const [bit, name] of FAIL_INFO_BITS) {
        if ((bit >> 3) < bytes.length && (bytes[bit >> 3] & (0x80 >> (bit & 7)))) failInfo.push(name);
      }
    } else {
      throw new VerificationError("PKIStatusInfo: unexpected field");
    }
  }
  const token = kids.length === 2 ? derExpect(kids[1], TAG_SEQUENCE, "timeStampToken").full : null;
  return { status, statusText, failInfo, token };
}

function parseSignedAttrs(node) {
  if (!node.constructed) throw new VerificationError("SignerInfo.signedAttrs: expected constructed [0]");
  const attrs = node.children().map((a) => {
    const kids = derSequence(a, "Attribute");
    if (kids.length !== 2) throw new VerificationError("Attribute: malformed");
    return { type: derOid(kids[0], "Attribute.type"), values: derExpect(kids[1], TAG_SET, "Attribute.values").children() };
  });
  // RFC 5652 §5.4: the signature covers the EXPLICIT SET OF encoding of the received bytes
  const setDer = Buffer.from(node.full);
  setDer[0] = 0x31;
  return { attrs, setDer };
}

function parseSignerInfo(node) {
  const kids = derSequence(node, "SignerInfo");
  let i = 0;
  derInteger(kids[i++], "SignerInfo.version");
  const sidNode = kids[i++];
  let sid;
  if (sidNode?.isUniversal(TAG_SEQUENCE) && sidNode.constructed) {
    const s = sidNode.children();
    if (s.length !== 2) throw new VerificationError("IssuerAndSerialNumber: malformed");
    sid = {
      type: "issuerAndSerialNumber",
      issuerDer: derExpect(s[0], TAG_SEQUENCE, "IssuerAndSerialNumber.issuer").full,
      serial: derInteger(s[1], "IssuerAndSerialNumber.serialNumber"),
    };
  } else if (sidNode?.isContext(0) && !sidNode.constructed) {
    sid = { type: "subjectKeyIdentifier", ski: sidNode.value };
  } else {
    throw new VerificationError("Unsupported SignerIdentifier type");
  }
  const digestAlgorithm = parseAlgorithmIdentifier(kids[i++], "SignerInfo.digestAlgorithm");
  const signedAttrs = kids[i]?.isContext(0) ? parseSignedAttrs(kids[i++]) : null;
  const signatureAlgorithm = parseAlgorithmIdentifier(kids[i++], "SignerInfo.signatureAlgorithm");
  const signature = derOctetString(kids[i++], "SignerInfo.signature");
  if (kids[i]?.isContext(1)) i++;
  if (i !== kids.length) throw new VerificationError("SignerInfo: unexpected trailing fields");
  return { sid, digestAlgorithm, signedAttrs, signatureAlgorithm, signature };
}

/** Parse a CMS ContentInfo(SignedData). Byte fields are views into the input; nothing is re-encoded. */
export function parseSignedData(der) {
  const ciKids = derSequence(derParse(der, "ContentInfo"), "ContentInfo");
  if (ciKids.length !== 2) throw new VerificationError("ContentInfo: unexpected number of fields");
  const contentType = derOid(ciKids[0], "ContentInfo.contentType");
  if (contentType !== OID_SIGNED_DATA) throw new VerificationError(`Token content is not CMS SignedData (${contentType})`);
  if (!ciKids[1].isContext(0) || !ciKids[1].constructed) throw new VerificationError("ContentInfo.content: expected [0]");
  const wrapped = ciKids[1].children();
  if (wrapped.length !== 1) throw new VerificationError("ContentInfo.content: malformed");
  const kids = derSequence(wrapped[0], "SignedData");
  let i = 0;
  derInteger(kids[i++], "SignedData.version");
  derExpect(kids[i++], TAG_SET, "SignedData.digestAlgorithms");
  const encap = derSequence(kids[i++], "EncapsulatedContentInfo");
  if (encap.length < 1 || encap.length > 2) throw new VerificationError("EncapsulatedContentInfo: malformed");
  const eContentType = derOid(encap[0], "eContentType");
  let eContent = null;
  if (encap.length === 2) {
    if (!encap[1].isContext(0) || !encap[1].constructed) throw new VerificationError("eContent: expected [0]");
    const inner = encap[1].children();
    if (inner.length !== 1) throw new VerificationError("eContent: malformed");
    eContent = derOctetString(inner[0], "eContent");
  }
  let certificates = [];
  if (kids[i]?.isContext(0)) {
    const node = kids[i++];
    if (!node.constructed) throw new VerificationError("SignedData.certificates: expected constructed [0]");
    certificates = node.children().filter((c) => c.isUniversal(TAG_SEQUENCE) && c.constructed).map((c) => c.full);
  }
  if (kids[i]?.isContext(1)) i++;
  const signerInfoNodes = derExpect(kids[i++], TAG_SET, "SignedData.signerInfos").children();
  if (i !== kids.length) throw new VerificationError("SignedData: unexpected trailing fields");
  return { eContentType, eContent, certificates, signerInfoNodes };
}

function parseAccuracy(node) {
  const acc = { seconds: 0, millis: 0, micros: 0 };
  for (const n of derSequence(node, "TSTInfo.accuracy")) {
    if (n.isUniversal(TAG_INTEGER)) acc.seconds = Number(derInteger(n, "accuracy.seconds"));
    else if (n.isContext(0)) acc.millis = Number(derImplicitInteger(n, "accuracy.millis"));
    else if (n.isContext(1)) acc.micros = Number(derImplicitInteger(n, "accuracy.micros"));
    else throw new VerificationError("TSTInfo.accuracy: unexpected field");
  }
  return acc;
}

export function parseTstInfo(tstDer) {
  const kids = derSequence(derParse(tstDer, "TSTInfo"), "TSTInfo");
  if (kids.length < 5) throw new VerificationError("TSTInfo: missing mandatory fields");
  const version = derInteger(kids[0], "TSTInfo.version");
  const policy = derOid(kids[1], "TSTInfo.policy");
  const mi = derSequence(kids[2], "TSTInfo.messageImprint");
  if (mi.length !== 2) throw new VerificationError("TSTInfo.messageImprint: malformed");
  const messageImprint = {
    hashAlgorithm: parseAlgorithmIdentifier(mi[0], "messageImprint.hashAlgorithm"),
    hashedMessage: derOctetString(mi[1], "messageImprint.hashedMessage"),
  };
  const serialNumber = derInteger(kids[3], "TSTInfo.serialNumber");
  const genTime = derCanonicalGenTime(kids[4]);

  let accuracy = null;
  let nonce = null;
  let stage = 0;
  for (const n of kids.slice(5)) {
    let s;
    if (n.isUniversal(TAG_SEQUENCE) && n.constructed) {
      s = 1;
      accuracy = parseAccuracy(n);
    } else if (n.isUniversal(TAG_BOOLEAN)) {
      s = 2;
      derBoolean(n, "TSTInfo.ordering");
    } else if (n.isUniversal(TAG_INTEGER)) {
      s = 3;
      nonce = derInteger(n, "TSTInfo.nonce");
    } else if (n.isContext(0)) {
      s = 4;
    } else if (n.isContext(1)) {
      s = 5;
    } else {
      throw new VerificationError("TSTInfo: unexpected optional field");
    }
    if (s <= stage) throw new VerificationError("TSTInfo: duplicated or out-of-order optional field");
    stage = s;
  }
  return { version, policy, messageImprint, serialNumber, genTime, accuracy, nonce };
}

export function formatAccuracy(acc) {
  if (!acc) return "unspecified";
  const parts = [];
  if (acc.seconds > 0) parts.push(`${acc.seconds}s`);
  if (acc.millis > 0) parts.push(`${acc.millis}ms`);
  if (acc.micros > 0) parts.push(`${acc.micros}us`);
  return parts.length ? parts.join(" ") : "unspecified";
}

export function isoMillis(d) {
  return d.toISOString();
}

export function isoSeconds(d) {
  return d.toISOString().replace(/\.\d+Z$/, "Z");
}

export { parseSignerInfo };
