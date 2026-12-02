// Embeddable RFC 3161 local token verifier (stateless, in-memory, no console output)

import crypto from "node:crypto";
import {
  DEFAULT_POLICY_OID, DEFAULT_CA_URL, DEFAULT_ROOT_SPKI_PIN, DEFAULT_OCSP_URL, DEFAULT_CRL_URL,
  DEFAULT_TIMEOUT, MAX_TIMEOUT, MAX_HTTP_BYTES, MAX_CRL_HTTP_BYTES, MAX_AIA_FETCHES, MAX_CHAIN_INTERMEDIATES,
  MIN_RSA_BITS, MAX_RSA_BITS, CLOCK_SKEW_MS,
  OID_TST_INFO, OID_CONTENT_TYPE, OID_MESSAGE_DIGEST, OID_SIGNING_CERT_V2, OID_SHA1,
  OID_RSA_ENCRYPTION, OID_RSA_SHA256, OID_RSA_SHA384, OID_RSA_SHA512,
  OID_ECDSA_SHA256, OID_ECDSA_SHA384, OID_ECDSA_SHA512,
  OID_EXT_SKI, OID_EXT_KEY_USAGE, OID_EXT_BASIC_CONSTRAINTS, OID_EXT_DELTA_CRL, OID_EXT_IDP,
  OID_EXT_CDP, OID_EXT_EKU, OID_EXT_AIA, OID_AD_OCSP, OID_AD_CA_ISSUERS, OID_OCSP_BASIC,
  OID_OCSP_NOCHECK, OID_EKU_TIMESTAMPING, OID_EKU_OCSP_SIGNING,
  VerificationError, UsageError, TransportError,
} from "./config.js";
import { errorInfo, newVerifyResult } from "./models.js";
import {
  TAG_BOOLEAN, TAG_INTEGER, TAG_OCTET_STRING, TAG_SEQUENCE, TAG_SET, TAG_UTC_TIME, TAG_GENERALIZED_TIME,
  assertStrictDer, derRead, derParse, derExpect, derSequence, derOid, derInteger, derEnumerated, derBoolean,
  derBitString, derOctetString, derTime, derGeneralizedTime, parseAlgorithmIdentifier,
  derEncode, derEncodeSequence, derEncodeOid, DER_NULL,
  bigintToHex, isGiven, isBytes, toBytes, pemOrDer, pemBlocks, timingSafeEq,
  hashNameFromDigestOid, checkInputs, hashInput, HASH_SPECS,
  parseSignedData, parseSignerInfo, parseTimeStampResp, parseTstInfo, pkiStatusLabel, isoMillis, isoSeconds,
} from "./asn1.js";
import { fetchBytes, isHttpUrl, urlPolicyCheck } from "./transport.js";

// signatureAlgorithm OID -> key family and bound hash ("" when the hash comes from digestAlgorithm)
const SIG_ALGS = {
  [OID_RSA_ENCRYPTION]: { family: "rsa", hash: "" },
  [OID_RSA_SHA256]: { family: "rsa", hash: "sha256" },
  [OID_RSA_SHA384]: { family: "rsa", hash: "sha384" },
  [OID_RSA_SHA512]: { family: "rsa", hash: "sha512" },
  [OID_ECDSA_SHA256]: { family: "ec", hash: "sha256" },
  [OID_ECDSA_SHA384]: { family: "ec", hash: "sha384" },
  [OID_ECDSA_SHA512]: { family: "ec", hash: "sha512" },
};
const ALLOWED_CURVES = new Set(["prime256v1", "secp384r1", "secp521r1"]);
const NONCE_RE = /^(?:0[xX])?[0-9a-fA-F]{1,256}$/;

const KU_DIGITAL_SIGNATURE = 0;
const KU_CONTENT_COMMITMENT = 1;
const KU_KEY_CERT_SIGN = 5;
const KU_CRL_SIGN = 6;

const OCSP_STATUS_NAMES = {
  1: "MALFORMED_REQUEST", 2: "INTERNAL_ERROR", 3: "TRY_LATER", 5: "SIG_REQUIRED", 6: "UNAUTHORIZED",
};

const sha1 = (buf) => crypto.createHash("sha1").update(buf).digest();

function verifyRaw(publicKey, family, hash, data, signature) {
  if (publicKey.asymmetricKeyType !== family) return false;
  try {
    const key = family === "rsa"
      ? { key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }
      : { key: publicKey, dsaEncoding: "der" };
    return crypto.verify(hash, data, key, signature);
  } catch {
    return false;
  }
}

/** Signature over certificate / CRL / OCSP bytes: algorithm must be hash-bound SHA-256/384/512. */
function verifyBoundSignature(publicKey, sigOid, data, signature) {
  const alg = SIG_ALGS[sigOid];
  if (!alg || !alg.hash) return false;
  return verifyRaw(publicKey, alg.family, alg.hash, data, signature);
}

// ── X.509 Name → RFC 4514 (§10) ─────────────────────────────────────────────

const NAME_SHORT = {
  "2.5.4.3": "CN", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
  "2.5.4.6": "C", "2.5.4.9": "STREET", "0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID",
};

function decodeDirectoryString(node) {
  if (node.cls === 0 && !node.constructed) {
    switch (node.tagNum) {
      case 12: return node.value.toString("utf8");
      case 18: case 19: case 20: case 22: case 26: return node.value.toString("latin1");
      case 30: {
        const b = Buffer.from(node.value);
        if (b.length % 2 === 0) return b.swap16().toString("utf16le");
        break;
      }
      case 28: {
        const v = node.value;
        if (v.length % 4 === 0) {
          let s = "";
          for (let i = 0; i < v.length; i += 4) s += String.fromCodePoint(v.readUInt32BE(i));
          return s;
        }
        break;
      }
      default: break;
    }
  }
  return null;
}

function escapeDnValue(val) {
  if (!val) return "";
  let v = val.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\+/g, "\\+").replace(/,/g, "\\,")
    .replace(/;/g, "\\;").replace(/</g, "\\<").replace(/>/g, "\\>").replace(/\0/g, "\\00");
  if (v[0] === "#" || v[0] === " ") v = `\\${v}`;
  if (v.endsWith(" ") && !v.endsWith("\\ ")) v = `${v.slice(0, -1)}\\ `;
  return v;
}

export function nameToRfc4514(nameDer) {
  const rdns = derSequence(derParse(nameDer, "Name"), "Name").map((rdn) =>
    derExpect(rdn, TAG_SET, "RelativeDistinguishedName").children().map((atv) => {
      const kids = derSequence(atv, "AttributeTypeAndValue");
      if (kids.length !== 2) throw new VerificationError("AttributeTypeAndValue: malformed");
      const oid = derOid(kids[0], "AttributeType");
      const str = decodeDirectoryString(kids[1]);
      const value = str === null ? `#${kids[1].full.toString("hex")}` : escapeDnValue(str);
      return `${NAME_SHORT[oid] ?? oid}=${value}`;
    }).join("+"));
  return rdns.reverse().join(",");
}

// ── X.509 certificate over the exact received DER ───────────────────────────

class Certificate {
  constructor(der, label = "Certificate") {
    this.der = Buffer.from(der);
    this.label = label;
    try {
      this.#parse();
    } catch (err) {
      throw new VerificationError(`Malformed ${label}: ${err.message}`);
    }
  }

  #parse() {
    const top = derSequence(derParse(this.der, "Certificate"), "Certificate");
    if (top.length !== 3) throw new VerificationError("Certificate: unexpected number of fields");
    const tbsNode = derExpect(top[0], TAG_SEQUENCE, "tbsCertificate");
    this.tbs = tbsNode.full;
    this.sigAlgOid = parseAlgorithmIdentifier(top[1], "Certificate.signatureAlgorithm");
    const sig = derBitString(top[2], "Certificate.signatureValue");
    if (sig.unusedBits !== 0) throw new VerificationError("Certificate.signatureValue has unused bits");
    this.signature = sig.bytes;

    const t = tbsNode.children();
    let i = 0;
    if (t[i]?.isContext(0)) {
      const v = t[i++].children();
      if (v.length !== 1) throw new VerificationError("tbsCertificate.version: malformed");
      derInteger(v[0], "tbsCertificate.version");
    }
    const serialNode = derExpect(t[i++], TAG_INTEGER, "tbsCertificate.serialNumber");
    this.serial = derInteger(serialNode);
    this.serialTlv = serialNode.full;
    this.tbsSigAlgOid = parseAlgorithmIdentifier(t[i++], "tbsCertificate.signature");
    this.issuerDer = derExpect(t[i++], TAG_SEQUENCE, "tbsCertificate.issuer").full;
    const validity = derSequence(t[i++], "tbsCertificate.validity");
    if (validity.length !== 2) throw new VerificationError("tbsCertificate.validity: malformed");
    this.notBefore = derTime(validity[0], "notBefore");
    this.notAfter = derTime(validity[1], "notAfter");
    this.subjectDer = derExpect(t[i++], TAG_SEQUENCE, "tbsCertificate.subject").full;
    const spkiNode = derExpect(t[i++], TAG_SEQUENCE, "subjectPublicKeyInfo");
    this.spkiDer = spkiNode.full;
    const spki = spkiNode.children();
    if (spki.length !== 2) throw new VerificationError("subjectPublicKeyInfo: malformed");
    const keyBits = derBitString(spki[1], "subjectPublicKey");
    if (keyBits.unusedBits !== 0) throw new VerificationError("subjectPublicKey has unused bits");
    this.keyBits = keyBits.bytes;
    if (t[i]?.isContext(1)) i++;
    if (t[i]?.isContext(2)) i++;
    this.extensions = new Map();
    if (t[i]?.isContext(3)) {
      const wrapped = t[i++].children();
      if (wrapped.length !== 1) throw new VerificationError("tbsCertificate.extensions: malformed");
      for (const extNode of derSequence(wrapped[0], "Extensions")) {
        const e = derSequence(extNode, "Extension");
        if (e.length < 2 || e.length > 3) throw new VerificationError("Extension: malformed");
        const oid = derOid(e[0], "Extension.extnID");
        const critical = e.length === 3 ? derBoolean(e[1], "Extension.critical") : false;
        const value = derOctetString(e[e.length - 1], "Extension.extnValue");
        if (this.extensions.has(oid)) throw new VerificationError(`duplicate extension ${oid}`);
        this.extensions.set(oid, { critical, value });
      }
    }
    if (i !== t.length) throw new VerificationError("tbsCertificate: unexpected trailing fields");
  }

  #extValue(oid, what) {
    const ext = this.extensions.get(oid);
    if (!ext) return null;
    try {
      return derParse(ext.value, what);
    } catch (err) {
      throw new VerificationError(`${this.label}: malformed ${what} extension: ${err.message}`);
    }
  }

  get publicKey() {
    if (!this._publicKey) {
      try {
        this._publicKey = crypto.createPublicKey({ key: this.spkiDer, format: "der", type: "spki" });
      } catch (err) {
        throw new VerificationError(`${this.label}: unsupported public key: ${err.message}`);
      }
    }
    return this._publicKey;
  }

  hasExtension(oid) {
    return this.extensions.has(oid);
  }

  basicConstraints() {
    const node = this.#extValue(OID_EXT_BASIC_CONSTRAINTS, "BasicConstraints");
    if (!node) return null;
    let ca = false;
    let pathLen = null;
    for (const n of derSequence(node, "BasicConstraints")) {
      if (n.isUniversal(TAG_BOOLEAN)) ca = derBoolean(n);
      else if (n.isUniversal(TAG_INTEGER)) pathLen = Number(derInteger(n));
      else throw new VerificationError(`${this.label}: malformed BasicConstraints extension`);
    }
    return { ca, pathLen };
  }

  /** @returns {((bit:number)=>boolean)|null} null when KeyUsage is absent */
  keyUsage() {
    const node = this.#extValue(OID_EXT_KEY_USAGE, "KeyUsage");
    if (!node) return null;
    const { bytes } = derBitString(node, "KeyUsage");
    return (bit) => (bit >> 3) < bytes.length && (bytes[bit >> 3] & (0x80 >> (bit & 7))) !== 0;
  }

  extendedKeyUsage() {
    const node = this.#extValue(OID_EXT_EKU, "ExtendedKeyUsage");
    if (!node) return null;
    const purposes = derSequence(node, "ExtendedKeyUsage").map((n) => derOid(n, "KeyPurposeId"));
    return { critical: this.extensions.get(OID_EXT_EKU).critical, purposes };
  }

  subjectKeyIdentifier() {
    const node = this.#extValue(OID_EXT_SKI, "SubjectKeyIdentifier");
    return node ? derOctetString(node, "SubjectKeyIdentifier") : null;
  }

  /** URIs (any scheme) of the AIA access descriptions with the given access method. */
  aiaUris(methodOid) {
    const node = this.#extValue(OID_EXT_AIA, "AuthorityInfoAccess");
    if (!node) return [];
    const out = [];
    for (const ad of derSequence(node, "AuthorityInfoAccess")) {
      const kids = derSequence(ad, "AccessDescription");
      if (kids.length !== 2) throw new VerificationError(`${this.label}: malformed AccessDescription`);
      if (derOid(kids[0], "accessMethod") !== methodOid) continue;
      if (kids[1].isContext(6) && !kids[1].constructed) out.push(kids[1].value.toString("latin1"));
    }
    return out;
  }

  /** URIs (any scheme) from CRLDistributionPoints fullName entries. */
  cdpUris() {
    const node = this.#extValue(OID_EXT_CDP, "CRLDistributionPoints");
    if (!node) return [];
    const out = [];
    for (const dp of derSequence(node, "CRLDistributionPoints")) {
      for (const field of derSequence(dp, "DistributionPoint")) {
        if (!field.isContext(0) || !field.constructed) continue;
        for (const dpName of field.children()) {
          if (!dpName.isContext(0) || !dpName.constructed) continue;
          for (const gn of dpName.children()) {
            if (gn.isContext(6) && !gn.constructed) out.push(gn.value.toString("latin1"));
          }
        }
      }
    }
    return out;
  }

  validAt(date) {
    return this.notBefore.getTime() <= date.getTime() && date.getTime() <= this.notAfter.getTime();
  }
}

/** Name match (byte-exact) + SHA-256/384/512 signature by the parent key. */
function issuedBy(child, parent) {
  if (!child.issuerDer.equals(parent.subjectDer)) return false;
  if (child.tbsSigAlgOid !== child.sigAlgOid) return false;
  try {
    return verifyBoundSignature(parent.publicKey, child.sigAlgOid, child.tbs, child.signature);
  } catch {
    return false;
  }
}

// ── Steps 1/2: structure, signer, CMS signature (shared with stamp) ─────────

/** Structure step: strict DER, TimeStampResp unwrapping, SignedData/TSTInfo shape, canonical genTime. */
export function parseToken(raw) {
  assertStrictDer(raw);
  const top = derRead(raw, 0);
  if (!top.isUniversal(TAG_SEQUENCE) || !top.constructed) throw new VerificationError("Token is not a DER SEQUENCE");
  let tokenDer = raw;
  const first = top.children()[0];
  if (first && first.isUniversal(TAG_SEQUENCE)) {
    const resp = parseTimeStampResp(raw);
    if (resp.status !== 0 && resp.status !== 1) {
      throw new VerificationError(`TimeStampResp status is not granted (${pkiStatusLabel(resp.status)})`);
    }
    if (!resp.token) throw new VerificationError("TimeStampResp contains no timeStampToken");
    tokenDer = resp.token;
  }
  const sd = parseSignedData(tokenDer);
  if (sd.eContentType !== OID_TST_INFO) throw new VerificationError(`encapContentInfo is not id-ct-TSTInfo (${sd.eContentType})`);
  if (!sd.eContent) throw new VerificationError("encapContentInfo has no eContent");
  assertStrictDer(sd.eContent);
  const tst = parseTstInfo(sd.eContent);
  if (tst.version !== 1n) throw new VerificationError(`TSTInfo.version must be v1, got ${tst.version}`);
  if (sd.signerInfoNodes.length !== 1) throw new VerificationError(`Expected 1 SignerInfo, got ${sd.signerInfoNodes.length}`);
  const signerInfo = parseSignerInfo(sd.signerInfoNodes[0]);
  if (signerInfo.signedAttrs) assertStrictDer(signerInfo.signedAttrs.setDer);
  const certs = sd.certificates.map((der) => new Certificate(der, "embedded certificate"));
  return { tokenDer: Buffer.from(tokenDer), signerInfo, tstDer: sd.eContent, tst, certs };
}

export function findSigner(pt) {
  if (pt.certs.length === 0) throw new VerificationError("SignedData contains no embedded certificates");
  const { sid } = pt.signerInfo;
  if (sid.type === "issuerAndSerialNumber") {
    const c = pt.certs.find((x) => x.serial === sid.serial && x.issuerDer.equals(sid.issuerDer));
    if (!c) throw new VerificationError(`TSU signer certificate (serial=${bigintToHex(sid.serial)}) not found in token`);
    return c;
  }
  const c = pt.certs.find((x) => {
    const ski = x.subjectKeyIdentifier();
    return ski !== null && timingSafeEq(ski, sid.ski);
  });
  if (!c) throw new VerificationError("TSU signer certificate matching SKI not found in token");
  return c;
}

function checkSignerKey(pub, family) {
  const d = pub.asymmetricKeyDetails ?? {};
  if (family === "rsa") {
    if (pub.asymmetricKeyType !== "rsa") {
      throw new VerificationError("signatureAlgorithm requires an RSA key but the signer key is not RSA");
    }
    if (!(d.modulusLength >= MIN_RSA_BITS && d.modulusLength <= MAX_RSA_BITS)) {
      throw new VerificationError(`RSA key size ${d.modulusLength} outside ${MIN_RSA_BITS}-${MAX_RSA_BITS}`);
    }
  } else {
    if (pub.asymmetricKeyType !== "ec") {
      throw new VerificationError("signatureAlgorithm requires an EC key but the signer key is not EC");
    }
    if (!ALLOWED_CURVES.has(d.namedCurve)) throw new VerificationError(`Unsupported EC curve ${d.namedCurve}`);
  }
}

function verifyEss(value, signer, certs) {
  let entries;
  try {
    const scv2 = derSequence(value, "SigningCertificateV2");
    if (scv2.length < 1) throw new VerificationError("empty");
    entries = derSequence(scv2[0], "SigningCertificateV2.certs");
  } catch (err) {
    throw new VerificationError(`Malformed SigningCertificateV2: ${err.message}`);
  }
  if (entries.length === 0) throw new VerificationError("SigningCertificateV2 contains no ESSCertIDv2 entries");
  entries.forEach((entryNode, idx) => {
    const ess = derSequence(entryNode, "ESSCertIDv2");
    let k = 0;
    let hashName = "sha256";
    if (ess[k]?.isUniversal(TAG_SEQUENCE)) {
      const algOid = parseAlgorithmIdentifier(ess[k++], "ESSCertIDv2.hashAlgorithm");
      hashName = hashNameFromDigestOid(algOid);
      if (!hashName) throw new VerificationError(`Disallowed ESSCertIDv2 hash algorithm OID: ${algOid}`);
    }
    const certHash = derOctetString(ess[k++], "ESSCertIDv2.certHash");
    if (certHash.length !== HASH_SPECS[hashName].size) {
      throw new VerificationError("ESSCertIDv2 certHash length does not match its hash algorithm");
    }
    const issuerSerial = ess[k] ? derSequence(ess[k++], "ESSCertIDv2.issuerSerial") : null;
    if (k !== ess.length) throw new VerificationError("Malformed ESSCertIDv2 entry");
    const h = (der) => crypto.createHash(hashName).update(der).digest();
    if (idx === 0) {
      if (!timingSafeEq(h(signer.der), certHash)) {
        throw new VerificationError("ESSCertIDv2 certificate hash does not match TSU certificate");
      }
      if (issuerSerial) {
        const gns = derSequence(issuerSerial[0], "IssuerSerial.issuer");
        const ok = issuerSerial.length === 2 && gns.length === 1 && gns[0].isContext(4) && gns[0].constructed
          && gns[0].children().length === 1 && gns[0].children()[0].full.equals(signer.issuerDer)
          && derInteger(issuerSerial[1], "IssuerSerial.serialNumber") === signer.serial;
        if (!ok) throw new VerificationError("ESSCertIDv2 issuerSerial does not match TSU certificate");
      }
    } else if (!certs.some((c) => timingSafeEq(h(c.der), certHash))) {
      throw new VerificationError("ESSCertIDv2 entry does not match any embedded certificate");
    }
  });
}

export function verifyCmsSignature(pt, signer) {
  const si = pt.signerInfo;
  const hashName = hashNameFromDigestOid(si.digestAlgorithm);
  if (!hashName) throw new VerificationError(`Disallowed CMS digest algorithm OID: ${si.digestAlgorithm}`);
  const alg = SIG_ALGS[si.signatureAlgorithm];
  if (!alg) throw new VerificationError(`Disallowed CMS signature algorithm OID: ${si.signatureAlgorithm}`);
  if (alg.hash && alg.hash !== hashName) {
    throw new VerificationError(`CMS digestAlgorithm (${hashName}) mismatches signatureAlgorithm (${alg.hash})`);
  }
  const pub = signer.publicKey;
  checkSignerKey(pub, alg.family);

  const signed = si.signedAttrs;
  if (!signed || signed.attrs.length === 0) throw new VerificationError("CMS SignerInfo missing required signedAttrs");
  const pick = (oid, label) => {
    const found = signed.attrs.filter((a) => a.type === oid);
    if (found.length !== 1 || found[0].values.length !== 1) {
      throw new VerificationError(`CMS signedAttrs must contain exactly one single-valued ${label} attribute`);
    }
    return found[0].values[0];
  };
  const ct = pick(OID_CONTENT_TYPE, "content-type");
  const md = pick(OID_MESSAGE_DIGEST, "message-digest");
  const scv2 = pick(OID_SIGNING_CERT_V2, "SigningCertificateV2");
  if (derOid(ct, "content-type") !== OID_TST_INFO) throw new VerificationError("Signed content-type attribute is not id-ct-TSTInfo");
  const expectedMd = crypto.createHash(hashName).update(pt.tstDer).digest();
  if (!timingSafeEq(derOctetString(md, "message-digest"), expectedMd)) {
    throw new VerificationError("CMS message-digest does not match TSTInfo DER");
  }
  verifyEss(scv2, signer, pt.certs);
  if (!verifyRaw(pub, alg.family, hashName, signed.setDer, si.signature)) {
    throw new VerificationError("Cryptographic signature verification failed");
  }
}

// ── Step 5: TSU profile ─────────────────────────────────────────────────────

function checkTsuProfile(tsu, genTime) {
  const bc = tsu.basicConstraints();
  if (bc && bc.ca) throw new VerificationError("TSU certificate has BasicConstraints CA=TRUE");
  const ku = tsu.keyUsage();
  if (ku && !(ku(KU_DIGITAL_SIGNATURE) || ku(KU_CONTENT_COMMITMENT))) {
    throw new VerificationError("TSU KeyUsage lacks digitalSignature/contentCommitment");
  }
  const eku = tsu.extendedKeyUsage();
  if (!eku) throw new VerificationError("TSU certificate missing ExtendedKeyUsage");
  if (!eku.critical) throw new VerificationError("TSU ExtendedKeyUsage is not marked critical");
  if (eku.purposes.length !== 1 || eku.purposes[0] !== OID_EKU_TIMESTAMPING) {
    throw new VerificationError("TSU ExtendedKeyUsage must contain ONLY id-kp-timeStamping");
  }
  if (!tsu.validAt(genTime)) {
    throw new VerificationError(
      `genTime ${isoMillis(genTime)} outside TSU validity [${isoSeconds(tsu.notBefore)}, ${isoSeconds(tsu.notAfter)}]`);
  }
}

// ── Step 6: depth-first chain building with bounded AIA caIssuers fetching ──

function parseCertBundle(raw) {
  if (raw.includes("-----BEGIN CERTIFICATE-----")) {
    return pemBlocks(raw, "CERTIFICATE").map((d) => new Certificate(d, "AIA caIssuers certificate"));
  }
  try {
    return [new Certificate(raw, "AIA caIssuers certificate")];
  } catch (certErr) {
    let sd;
    try {
      sd = parseSignedData(raw);
    } catch {
      throw certErr;
    }
    return sd.certificates.map((c) => new Certificate(c, "AIA caIssuers certificate"));
  }
}

/** [skip, validated addresses to pin] for a certificate-embedded URL; records a warning when blocked. */
async function policySkip(net, kind, url, warnings) {
  const [reason, addrs] = await urlPolicyCheck(url, net.allowHttp, net.allowPrivateNetwork);
  if (reason === null) return [false, addrs];
  warnings.push(`Skipped ${kind} URL ${url}: ${reason}`);
  return [true, null];
}

async function verifyChain(tsu, embedded, root, genTime, allowAia, net, warnings) {
  const rootBc = root.basicConstraints();
  if (!rootBc) throw new VerificationError("Trust anchor missing BasicConstraints");
  if (!rootBc.ca) throw new VerificationError("Trust anchor BasicConstraints CA is FALSE");
  const rootKu = root.keyUsage();
  if (rootKu && !rootKu(KU_KEY_CERT_SIGN)) throw new VerificationError("Trust anchor KeyUsage missing keyCertSign");
  if (!root.validAt(genTime)) throw new VerificationError("genTime outside Root CA validity window");
  if (!issuedBy(root, root)) throw new VerificationError("Root CA self-signature invalid");

  const key = (c) => c.der.toString("base64");
  const pool = [];
  const poolKeys = new Set([key(tsu), key(root)]);
  for (const c of embedded) {
    if (!poolKeys.has(key(c))) {
      poolKeys.add(key(c));
      pool.push(c);
    }
  }
  const state = { budget: MAX_AIA_FETCHES, transportErr: null };
  const fetched = new Set();

  const fetchAia = async (current) => {
    let added = false;
    for (const url of current.aiaUris(OID_AD_CA_ISSUERS)) {
      if (fetched.has(url)) continue;
      fetched.add(url);
      let raw;
      try {
        const [skip, addrs] = await policySkip(net, "AIA caIssuers", url, warnings);
        if (skip) continue;
        if (state.budget <= 0) break;
        state.budget--;
        raw = await fetchBytes(net.transport, "GET", url, MAX_HTTP_BYTES, net.timeout, null, null, addrs);
      } catch (err) {
        if (!(err instanceof TransportError)) throw err;
        state.transportErr = err.message;
        continue;
      }
      let bundle;
      try {
        bundle = parseCertBundle(raw);
      } catch (err) {
        warnings.push(`Ignored unusable AIA caIssuers response (${url}): ${err.message}`);
        continue;
      }
      let fresh = false;
      for (const c of bundle) {
        if (!poolKeys.has(key(c))) {
          poolKeys.add(key(c));
          pool.push(c);
          fresh = true;
        }
      }
      if (fresh) {
        warnings.push(`Fetched missing intermediate CA via AIA caIssuers (${url})`);
        added = true;
      }
    }
    return added;
  };

  const acceptable = (child, cand, caBelow) => {
    if (!issuedBy(child, cand)) return false;
    const bc = cand.basicConstraints();
    if (!bc || !bc.ca || (bc.pathLen !== null && caBelow > bc.pathLen)) return false;
    const ku = cand.keyUsage();
    if (ku && !ku(KU_KEY_CERT_SIGN)) return false;
    return cand.validAt(genTime);
  };

  const dfs = async (current, chain, chainKeys) => {
    const intermediates = chain.length - 1;
    if (issuedBy(current, root) && (rootBc.pathLen === null || intermediates <= rootBc.pathLen)) return [...chain, root];
    if (intermediates >= MAX_CHAIN_INTERMEDIATES) return null;
    const tried = new Set();
    for (;;) {
      for (const cand of [...pool]) {
        const k = key(cand);
        if (tried.has(k) || chainKeys.has(k) || !cand.subjectDer.equals(current.issuerDer)) continue;
        tried.add(k);
        if (!acceptable(current, cand, intermediates)) continue;
        const found = await dfs(cand, [...chain, cand], new Set([...chainKeys, k]));
        if (found) return found;
      }
      if (!(allowAia && await fetchAia(current))) return null;
    }
  };

  const chain = await dfs(tsu, [tsu], new Set([key(tsu)]));
  if (!chain) {
    if (state.transportErr !== null) {
      throw new TransportError(`Cannot build X.509 chain: AIA caIssuers fetch failed: ${state.transportErr}`);
    }
    throw new VerificationError("Cannot build verified X.509 chain from TSU certificate to trust anchor");
  }
  return { issuer: chain[1], chainLength: chain.length };
}

// ── Step 7a: OCSP (RFC 6960) ────────────────────────────────────────────────

function parseOcspResponse(buf) {
  const top = derSequence(derParse(buf, "OCSPResponse"), "OCSPResponse");
  if (top.length < 1 || top.length > 2) throw new VerificationError("OCSPResponse: unexpected number of fields");
  const status = Number(derEnumerated(top[0], "responseStatus"));
  if (status !== 0) return { status };
  if (top.length !== 2 || !top[1].isContext(0) || !top[1].constructed) throw new VerificationError("OCSPResponse: missing responseBytes");
  const rbWrapped = top[1].children();
  if (rbWrapped.length !== 1) throw new VerificationError("responseBytes: malformed");
  const rb = derSequence(rbWrapped[0], "ResponseBytes");
  if (rb.length !== 2) throw new VerificationError("ResponseBytes: malformed");
  const responseType = derOid(rb[0], "responseType");
  if (responseType !== OID_OCSP_BASIC) throw new VerificationError(`Unsupported OCSP responseType ${responseType}`);

  const basic = derSequence(derParse(derOctetString(rb[1], "response"), "BasicOCSPResponse"), "BasicOCSPResponse");
  if (basic.length < 3 || basic.length > 4) throw new VerificationError("BasicOCSPResponse: unexpected number of fields");
  const tbsNode = derExpect(basic[0], TAG_SEQUENCE, "tbsResponseData");
  const sigAlgOid = parseAlgorithmIdentifier(basic[1], "BasicOCSPResponse.signatureAlgorithm");
  const sig = derBitString(basic[2], "BasicOCSPResponse.signature");
  if (sig.unusedBits !== 0) throw new VerificationError("BasicOCSPResponse.signature has unused bits");
  let certs = [];
  if (basic.length === 4) {
    if (!basic[3].isContext(0) || !basic[3].constructed) throw new VerificationError("BasicOCSPResponse.certs: expected [0]");
    const wrapped = basic[3].children();
    if (wrapped.length !== 1) throw new VerificationError("BasicOCSPResponse.certs: malformed");
    certs = derSequence(wrapped[0], "BasicOCSPResponse.certs").map((c) => new Certificate(c.full, "OCSP responder certificate"));
  }

  const t = tbsNode.children();
  let i = 0;
  if (t[i]?.isContext(0)) i++;
  const ridNode = t[i++];
  let responderId;
  if (ridNode?.isContext(1) && ridNode.constructed) {
    const inner = ridNode.children();
    if (inner.length !== 1) throw new VerificationError("ResponderID.byName: malformed");
    responderId = { byName: derExpect(inner[0], TAG_SEQUENCE, "ResponderID.byName").full };
  } else if (ridNode?.isContext(2) && ridNode.constructed) {
    const inner = ridNode.children();
    if (inner.length !== 1) throw new VerificationError("ResponderID.byKey: malformed");
    responderId = { byKey: derOctetString(inner[0], "ResponderID.byKey") };
  } else {
    throw new VerificationError("ResponderID: unexpected encoding");
  }
  derGeneralizedTime(t[i++], "OCSP producedAt");
  const responses = derSequence(t[i++], "ResponseData.responses").map((srNode) => {
    const sr = derSequence(srNode, "SingleResponse");
    let j = 0;
    const cid = derSequence(sr[j++], "CertID");
    if (cid.length !== 4) throw new VerificationError("CertID: malformed");
    const certId = {
      hashAlgorithm: parseAlgorithmIdentifier(cid[0], "CertID.hashAlgorithm"),
      issuerNameHash: derOctetString(cid[1], "CertID.issuerNameHash"),
      issuerKeyHash: derOctetString(cid[2], "CertID.issuerKeyHash"),
      serialNumber: derInteger(cid[3], "CertID.serialNumber"),
    };
    const statusNode = sr[j++];
    if (!statusNode || statusNode.cls !== 2 || statusNode.tagNum > 2) throw new VerificationError("CertStatus: malformed");
    let revocationTime = null;
    if (statusNode.tagNum === 1) {
      const ri = statusNode.children();
      revocationTime = ri.length ? derGeneralizedTime(ri[0], "OCSP revocationTime") : null;
    }
    const thisUpdate = derGeneralizedTime(sr[j++], "OCSP thisUpdate");
    let nextUpdate = null;
    if (sr[j]?.isContext(0)) {
      const nu = sr[j++].children();
      if (nu.length !== 1) throw new VerificationError("SingleResponse.nextUpdate: malformed");
      nextUpdate = derGeneralizedTime(nu[0], "OCSP nextUpdate");
    }
    if (sr[j]?.isContext(1)) j++;
    if (j !== sr.length) throw new VerificationError("SingleResponse: unexpected trailing fields");
    return { certId, certStatus: statusNode.tagNum, revocationTime, thisUpdate, nextUpdate };
  });
  return { status, tbsDer: tbsNode.full, sigAlgOid, signature: sig.bytes, certs, responderId, responses };
}

function matchesResponderId(cert, rid) {
  if (rid.byName) return cert.subjectDer.equals(rid.byName);
  return timingSafeEq(sha1(cert.keyBits), rid.byKey);
}

function resolveOcspSigner(resp, issuer, now) {
  if (matchesResponderId(issuer, resp.responderId)) return issuer;
  for (const cand of resp.certs) {
    if (!matchesResponderId(cand, resp.responderId)) continue;
    if (!issuedBy(cand, issuer)) throw new VerificationError("OCSP responder certificate is not issued by the TSU issuer");
    if (!cand.validAt(now)) throw new VerificationError("OCSP responder certificate expired or not yet valid");
    const ku = cand.keyUsage();
    if (ku && !ku(KU_DIGITAL_SIGNATURE)) throw new VerificationError("OCSP responder certificate missing digitalSignature KeyUsage");
    const eku = cand.extendedKeyUsage();
    if (!eku) throw new VerificationError("OCSP responder certificate missing ExtendedKeyUsage");
    if (!eku.purposes.includes(OID_EKU_OCSP_SIGNING)) throw new VerificationError("OCSP responder certificate missing id-kp-OCSPSigning EKU");
    if (!cand.hasExtension(OID_OCSP_NOCHECK)) {
      throw new VerificationError("OCSP responder certificate missing id-pkix-ocsp-nocheck extension");
    }
    return cand;
  }
  throw new VerificationError("No valid OCSP responder certificate matching ResponderID");
}

async function checkOcsp(tsu, issuer, url, net, pinnedAddresses = null) {
  const issuerNameHash = sha1(issuer.subjectDer);
  const issuerKeyHash = sha1(issuer.keyBits);
  const certId = derEncodeSequence(
    derEncodeSequence(derEncodeOid(OID_SHA1), DER_NULL),
    derEncode(0x04, issuerNameHash),
    derEncode(0x04, issuerKeyHash),
    tsu.serialTlv,
  );
  const reqDer = derEncodeSequence(derEncodeSequence(derEncodeSequence(derEncodeSequence(certId))));
  const body = await fetchBytes(net.transport, "POST", url, MAX_HTTP_BYTES, net.timeout, reqDer, "application/ocsp-request", pinnedAddresses);
  let resp;
  try {
    resp = parseOcspResponse(body);
  } catch (err) {
    throw new VerificationError(`Malformed OCSPResponse DER: ${err.message}`);
  }
  if (resp.status !== 0) {
    throw new VerificationError(`OCSP responder returned non-successful status: ${OCSP_STATUS_NAMES[resp.status] ?? `status(${resp.status})`}`);
  }
  const now = new Date();
  const signer = resolveOcspSigner(resp, issuer, now);
  if (!SIG_ALGS[resp.sigAlgOid]?.hash) throw new VerificationError(`Disallowed OCSP signature hash algorithm: ${resp.sigAlgOid}`);
  if (!verifyBoundSignature(signer.publicKey, resp.sigAlgOid, resp.tbsDer, resp.signature)) {
    throw new VerificationError("Cryptographic signature verification failed");
  }
  if (resp.responses.length !== 1) throw new VerificationError(`OCSP response must contain exactly one SingleResponse, got ${resp.responses.length}`);
  const sr = resp.responses[0];
  if (sr.certId.hashAlgorithm !== OID_SHA1 || !timingSafeEq(sr.certId.issuerNameHash, issuerNameHash)
      || !timingSafeEq(sr.certId.issuerKeyHash, issuerKeyHash) || sr.certId.serialNumber !== tsu.serial) {
    throw new VerificationError("OCSP response CertID does not match TSU certificate and issuer");
  }
  if (sr.thisUpdate.getTime() > now.getTime() + CLOCK_SKEW_MS) throw new VerificationError("OCSP thisUpdate missing or in the future");
  if (!sr.nextUpdate) throw new VerificationError("OCSP response missing mandatory nextUpdate");
  if (now.getTime() - CLOCK_SKEW_MS > sr.nextUpdate.getTime()) {
    throw new VerificationError(`OCSP response expired at ${isoSeconds(sr.nextUpdate)}`);
  }
  if (sr.certStatus === 1) {
    const at = sr.revocationTime ? isoSeconds(sr.revocationTime) : "unknown time";
    throw new VerificationError(`TSU certificate is REVOKED via OCSP (at ${at})`);
  }
  if (sr.certStatus !== 0) throw new VerificationError("OCSP responder returned UNKNOWN status for TSU certificate");
  return {
    method: "ocsp", status: "good", source: url,
    thisUpdate: isoSeconds(sr.thisUpdate), nextUpdate: isoSeconds(sr.nextUpdate), fallbackUsed: false,
  };
}

// ── Step 7b: CRL ────────────────────────────────────────────────────────────

function parseCrl(raw) {
  const der = pemOrDer(raw, ["X509 CRL"]);
  const top = derSequence(derParse(der, "CertificateList"), "CertificateList");
  if (top.length !== 3) throw new VerificationError("CertificateList: unexpected number of fields");
  const tbsNode = derExpect(top[0], TAG_SEQUENCE, "tbsCertList");
  const sigAlgOid = parseAlgorithmIdentifier(top[1], "CertificateList.signatureAlgorithm");
  const sig = derBitString(top[2], "CertificateList.signatureValue");
  if (sig.unusedBits !== 0) throw new VerificationError("CRL signature has unused bits");

  const t = tbsNode.children();
  let i = 0;
  if (t[i]?.isUniversal(TAG_INTEGER)) i++;
  const tbsSigAlgOid = parseAlgorithmIdentifier(t[i++], "tbsCertList.signature");
  const issuerDer = derExpect(t[i++], TAG_SEQUENCE, "tbsCertList.issuer").full;
  const thisUpdate = derTime(t[i++], "CRL thisUpdate");
  let nextUpdate = null;
  if (t[i] && t[i].cls === 0 && (t[i].tagNum === TAG_UTC_TIME || t[i].tagNum === TAG_GENERALIZED_TIME)) {
    nextUpdate = derTime(t[i++], "CRL nextUpdate");
  }
  const revoked = [];
  if (t[i]?.isUniversal(TAG_SEQUENCE)) {
    for (const entryNode of t[i++].children()) {
      const entry = derSequence(entryNode, "revokedCertificate");
      if (entry.length < 2) throw new VerificationError("bad revokedCertificate entry");
      revoked.push({ serial: derInteger(entry[0], "userCertificate"), date: derTime(entry[1], "revocationDate") });
    }
  }
  const extensions = new Map();
  if (t[i]?.isContext(0)) {
    const wrapped = t[i++].children();
    if (wrapped.length !== 1) throw new VerificationError("crlExtensions: malformed");
    for (const extNode of derSequence(wrapped[0], "crlExtensions")) {
      const e = derSequence(extNode, "Extension");
      if (e.length < 2 || e.length > 3) throw new VerificationError("Extension: malformed");
      const oid = derOid(e[0], "Extension.extnID");
      if (extensions.has(oid)) throw new VerificationError(`duplicate CRL extension ${oid}`);
      extensions.set(oid, derOctetString(e[e.length - 1], "Extension.extnValue"));
    }
  }
  if (i !== t.length) throw new VerificationError("tbsCertList: unexpected trailing fields");
  return { tbsDer: tbsNode.full, sigAlgOid, tbsSigAlgOid, signature: sig.bytes, issuerDer, thisUpdate, nextUpdate, revoked, extensions };
}

/** False when the IDP restricts scope (partitioned, reason subset, CA-only, indirect, attribute-only). */
function idpScopeOk(idpValue) {
  for (const field of derSequence(derParse(idpValue, "IssuingDistributionPoint"), "IssuingDistributionPoint")) {
    if (field.cls !== 2) throw new VerificationError("IssuingDistributionPoint: unexpected field");
    const tag = field.tagNum;
    if (tag === 0 || tag === 3) return false;
    if (tag === 2 || tag === 4 || tag === 5) {
      if (field.constructed || field.value.length !== 1) throw new VerificationError("IssuingDistributionPoint: malformed BOOLEAN");
      if (field.value[0] !== 0) return false;
    }
  }
  return true;
}

function checkCrl(tsu, issuer, crlRaw, source, fallbackUsed) {
  let crl;
  try {
    crl = parseCrl(crlRaw);
  } catch (err) {
    throw new VerificationError(`Malformed CRL (${source}): ${err.message}`);
  }
  if (!crl.issuerDer.equals(issuer.subjectDer)) throw new VerificationError("CRL issuer does not match TSU issuer subject");
  const ku = issuer.keyUsage();
  if (ku && !ku(KU_CRL_SIGN)) throw new VerificationError("TSU issuer certificate missing cRLSign KeyUsage");
  if (!SIG_ALGS[crl.sigAlgOid]?.hash) throw new VerificationError(`Disallowed CRL signature hash algorithm: ${crl.sigAlgOid}`);
  if (crl.tbsSigAlgOid !== crl.sigAlgOid
      || !verifyBoundSignature(issuer.publicKey, crl.sigAlgOid, crl.tbsDer, crl.signature)) {
    throw new VerificationError("CRL signature is NOT valid under issuer CA");
  }
  if (crl.extensions.has(OID_EXT_DELTA_CRL)) throw new VerificationError("Delta CRL is not accepted as a full revocation list");
  if (crl.extensions.has(OID_EXT_IDP) && !idpScopeOk(crl.extensions.get(OID_EXT_IDP))) {
    throw new VerificationError("CRL IssuingDistributionPoint restricts scope (partitioned/indirect/CA-only/reason-subset)");
  }
  const now = Date.now();
  if (crl.thisUpdate.getTime() > now + CLOCK_SKEW_MS) throw new VerificationError("CRL thisUpdate is in the future");
  if (!crl.nextUpdate) throw new VerificationError("CRL missing mandatory nextUpdate");
  if (now - CLOCK_SKEW_MS > crl.nextUpdate.getTime()) throw new VerificationError(`CRL expired at ${isoSeconds(crl.nextUpdate)}`);
  const hit = crl.revoked.find((r) => r.serial === tsu.serial);
  if (hit) throw new VerificationError(`TSU certificate is REVOKED in CRL (at ${isoSeconds(hit.date)})`);
  return {
    method: "crl", status: "good", source,
    thisUpdate: isoSeconds(crl.thisUpdate), nextUpdate: isoSeconds(crl.nextUpdate), fallbackUsed,
  };
}

/** override -> first certificate-embedded URL (subject to network policy) -> default.
 *  Returns [url, validated addresses to pin] (addresses null for trusted-configuration URLs). */
async function selectUrl(net, override, embedded, kind, fallback, warnings) {
  if (override) return [override, null];
  if (embedded.length) {
    const [skip, addrs] = await policySkip(net, kind, embedded[0], warnings);
    if (!skip) return [embedded[0], addrs];
  }
  return [fallback, null];
}

// ── VERIFY (public API) ─────────────────────────────────────────────────────

const ALL_CHECKS = new Set(["structure", "cmsSignature", "messageImprint", "policyAndNonce", "tsuProfile", "certChain", "revocation"]);

export function normalizeTimeout(timeout) {
  if (!isGiven(timeout)) return DEFAULT_TIMEOUT;
  if (typeof timeout !== "number" || !Number.isFinite(timeout) || timeout <= 0 || timeout > MAX_TIMEOUT) {
    throw new UsageError(`timeout must be a positive number of seconds (<= ${MAX_TIMEOUT})`);
  }
  return timeout;
}

/**
 * Verify an RFC 3161 TimeStampToken entirely in memory across all 7 mandatory checks.
 * Never touches the filesystem, never prints, and always resolves to a VerifyResult.
 * @param {{token:Uint8Array, data?:Uint8Array, stream?:AsyncIterable<Uint8Array>, digest?:Uint8Array, nonce?:string,
 *          policyOid?:string, ca?:Uint8Array, ocspUrl?:string, crlUrl?:string, offlineCrl?:Uint8Array, offline?:boolean,
 *          allowHttp?:boolean, allowPrivateNetwork?:boolean, timeout?:number, transport?:Function}} options
 */
export async function verify(options = {}) {
  const res = newVerifyResult();
  const fail = (exitCode, category, step, message) => {
    res.valid = false;
    res.exitCode = exitCode;
    if (ALL_CHECKS.has(step)) res.checks[step] = { passed: false, detail: message };
    res.error = errorInfo(category, step, message);
    return res;
  };
  const o = options ?? {};
  const { token, data, stream, digest, nonce, ca, offlineCrl, transport } = o;
  const policyOid = o.policyOid || DEFAULT_POLICY_OID;

  if (!isGiven(token)) return fail(1, "usage", "input", "token is required");
  if (!isBytes(token)) return fail(1, "usage", "input", "token must be a Buffer or Uint8Array");
  const inputErr = checkInputs({ data, stream, digest });
  if (inputErr) return fail(1, "usage", "input", inputErr);
  let expectedNonce = null;
  if (isGiven(nonce)) {
    if (typeof nonce !== "string" || !NONCE_RE.test(nonce)) return fail(1, "usage", "input", `Invalid nonce hex: ${JSON.stringify(nonce)}`);
    expectedNonce = BigInt(`0x${nonce.replace(/^0[xX]/, "")}`);
  }
  for (const [label, url] of [["ocspUrl", o.ocspUrl], ["crlUrl", o.crlUrl]]) {
    if (isGiven(url) && !isHttpUrl(url)) return fail(1, "usage", "input", `Invalid ${label}: unsupported URL scheme`);
  }
  if (isGiven(ca) && !isBytes(ca)) return fail(1, "usage", "input", "ca must be a Buffer or Uint8Array");
  if (isGiven(offlineCrl) && !isBytes(offlineCrl)) return fail(1, "usage", "input", "offlineCrl must be a Buffer or Uint8Array");
  if (o.offline && (!isGiven(ca) || !isGiven(offlineCrl))) return fail(1, "usage", "input", "Offline mode requires ca and offlineCrl");
  if (isGiven(transport) && typeof transport !== "function") return fail(1, "usage", "input", "transport must be a function");
  let timeout;
  try {
    timeout = normalizeTimeout(o.timeout);
  } catch (err) {
    return fail(1, "usage", "input", err.message);
  }
  const net = { allowHttp: Boolean(o.allowHttp), allowPrivateNetwork: Boolean(o.allowPrivateNetwork), timeout, transport };

  let root;
  if (isGiven(ca)) {
    try {
      root = new Certificate(pemOrDer(toBytes(ca, "ca"), ["CERTIFICATE"]), "Root CA certificate");
    } catch (err) {
      return fail(1, "usage", "trustAnchor", `Cannot parse Root CA certificate: ${err.message}`);
    }
  } else {
    let rootBytes;
    try {
      rootBytes = await fetchBytes(transport, "GET", DEFAULT_CA_URL, MAX_HTTP_BYTES, timeout);
    } catch (err) {
      return fail(1, "transport", "trustAnchor", `Cannot fetch Root CA: ${err.message}`);
    }
    try {
      root = new Certificate(pemOrDer(rootBytes, ["CERTIFICATE"]), "Root CA certificate");
    } catch (err) {
      return fail(2, "verification", "trustAnchor", `Cannot parse fetched Root CA certificate: ${err.message}`);
    }
    const got = crypto.createHash("sha256").update(root.spkiDer).digest("hex");
    if (!timingSafeEq(Buffer.from(got), Buffer.from(DEFAULT_ROOT_SPKI_PIN))) {
      return fail(2, "verification", "trustAnchor", `Auto-fetched Root CA SPKI pin mismatch: got=${got} expected=${DEFAULT_ROOT_SPKI_PIN}`);
    }
  }

  let step = "structure";
  try {
    const pt = parseToken(toBytes(token, "token"));
    const tst = pt.tst;
    res.serial = bigintToHex(tst.serialNumber);
    res.genTime = isoMillis(tst.genTime);
    res.checks.structure = { passed: true, detail: "valid CMS SignedData / TSTInfo" };

    step = "cmsSignature";
    const signer = findSigner(pt);
    verifyCmsSignature(pt, signer);
    res.checks.cmsSignature = { passed: true, detail: "CMS signature & ESSCertIDv2 valid" };

    step = "messageImprint";
    const imprintOid = tst.messageImprint.hashAlgorithm;
    const hashName = hashNameFromDigestOid(imprintOid);
    if (!hashName) throw new VerificationError(`Unsupported messageImprint hash OID: ${imprintOid}`);
    const label = HASH_SPECS[hashName].label;
    const tokenDigest = tst.messageImprint.hashedMessage;
    res.hashAlgorithm = label;
    res.imprint = tokenDigest.toString("hex");
    let expected;
    try {
      expected = await hashInput({ data, stream, digest }, hashName);
    } catch (err) {
      return fail(1, "io", "messageImprint", `Cannot read input stream: ${err?.message ?? err}`);
    }
    if (!timingSafeEq(tokenDigest, expected)) {
      throw new VerificationError(`messageImprint mismatch: token=${tokenDigest.toString("hex")} input=${expected.toString("hex")}`);
    }
    res.checks.messageImprint = { passed: true, detail: `${label} matches (${expected.toString("hex").slice(0, 16)}...)` };

    step = "policyAndNonce";
    res.policy = tst.policy;
    res.nonce = tst.nonce !== null ? bigintToHex(tst.nonce) : null;
    if (tst.policy !== policyOid) throw new VerificationError(`Policy OID mismatch: token=${tst.policy} expected=${policyOid}`);
    let nonceNote;
    if (expectedNonce !== null) {
      if (tst.nonce === null || tst.nonce !== expectedNonce) {
        const got = tst.nonce === null ? "none" : bigintToHex(tst.nonce);
        throw new VerificationError(`Nonce mismatch: expected=${expectedNonce.toString(16)} token=${got}`);
      }
      nonceNote = `nonce=${expectedNonce.toString(16).padStart(16, "0")}`;
    } else {
      nonceNote = `nonce=${tst.nonce !== null ? "present" : "none"} (unchecked)`;
    }
    res.checks.policyAndNonce = { passed: true, detail: `policy=${tst.policy}, ${nonceNote}` };

    step = "tsuProfile";
    checkTsuProfile(signer, tst.genTime);
    res.checks.tsuProfile = { passed: true, detail: `CA:FALSE, critical-only timeStamping EKU, KeyUsage & validity at ${res.genTime}` };

    step = "certChain";
    const { issuer, chainLength } = await verifyChain(signer, pt.certs, root, tst.genTime,
      !isGiven(offlineCrl) && !o.offline, net, res.warnings);
    const rootSubject = nameToRfc4514(root.subjectDer);
    res.chainLength = chainLength;
    res.rootSubject = rootSubject;
    res.checks.certChain = { passed: true, detail: `${chainLength}-cert chain verified against ${rootSubject}` };

    step = "revocation";
    let rev;
    if (isGiven(offlineCrl)) {
      rev = checkCrl(signer, issuer, toBytes(offlineCrl, "offlineCrl"), "offline-memory", false);
    } else {
      const [ocspTarget, ocspAddrs] = await selectUrl(net, o.ocspUrl, signer.aiaUris(OID_AD_OCSP), "AIA OCSP", DEFAULT_OCSP_URL, res.warnings);
      try {
        rev = await checkOcsp(signer, issuer, ocspTarget, net, ocspAddrs);
      } catch (err) {
        if (!(err instanceof TransportError)) throw err;
        const [crlTarget, crlAddrs] = await selectUrl(net, o.crlUrl, signer.cdpUris(), "CRL distribution point", DEFAULT_CRL_URL, res.warnings);
        res.warnings.push(`OCSP transport unavailable (${err.message}); fell back to CRL ${crlTarget}`);
        const crlBytes = await fetchBytes(transport, "GET", crlTarget, MAX_CRL_HTTP_BYTES, timeout, null, null, crlAddrs);
        rev = checkCrl(signer, issuer, crlBytes, crlTarget, true);
      }
    }
    res.revocation = rev;
    res.checks.revocation = {
      passed: true,
      detail: rev.method === "ocsp"
        ? `OCSP good (thisUpdate=${rev.thisUpdate}, nextUpdate=${rev.nextUpdate})`
        : `CRL good (${rev.source}, nextUpdate=${rev.nextUpdate})`,
    };
    res.valid = true;
    res.exitCode = 0;
    res.error = null;
    return res;
  } catch (err) {
    if (err instanceof TransportError) return fail(1, "transport", step, err.message);
    if (err instanceof VerificationError) return fail(2, "verification", step, err.message);
    return fail(2, "verification", step, `${err?.name ?? "Error"}: ${err?.message ?? err}`);
  }
}
