// Embeddable RFC 3161 timestamping client (stateless, in-memory, no console output)

import crypto from "node:crypto";
import { DEFAULT_TSA_URL, DEFAULT_POLICY_OID, MAX_HTTP_BYTES, VerificationError } from "./config.js";
import { errorInfo, newStampResult } from "./models.js";
import {
  derEncode, derEncodeSequence, derEncodeOid, derEncodeInteger, DER_NULL,
  assertStrictDer, bigintToHex, isGiven, timingSafeEq, hashSpecByName, checkInputs, hashInput,
  parseTimeStampResp, pkiStatusLabel, formatAccuracy, isoMillis,
} from "./asn1.js";
import { fetchBytes, isHttpUrl } from "./transport.js";
import { parseToken, findSigner, verifyCmsSignature, normalizeTimeout } from "./verifier.js";

function buildTimeStampRequest(digest, hashOid, policyOid, nonce) {
  return derEncodeSequence(
    derEncodeInteger(1n),
    derEncodeSequence(derEncodeSequence(derEncodeOid(hashOid), DER_NULL), derEncode(0x04, digest)),
    derEncodeOid(policyOid),
    derEncodeInteger(nonce),
    Buffer.from([0x01, 0x01, 0xff]),
  );
}

/**
 * Request an RFC 3161 TimeStampToken. The token is returned in `tokenDer`; nothing is written anywhere.
 * Never prints; always resolves to a StampResult.
 * @param {{data?:Uint8Array, stream?:AsyncIterable<Uint8Array>, digest?:Uint8Array, hashAlg?:"sha256"|"sha384"|"sha512",
 *          tsaUrl?:string, policyOid?:string, timeout?:number, transport?:Function}} options
 * @returns {Promise<import("./models.js").StampResult>}
 */
export async function stamp(options = {}) {
  const res = newStampResult();
  const fail = (exitCode, category, step, message) => {
    res.ok = false;
    res.exitCode = exitCode;
    res.error = errorInfo(category, step, message);
    return res;
  };
  const o = options ?? {};
  const { data, stream, digest, transport } = o;
  const tsaUrl = o.tsaUrl ?? DEFAULT_TSA_URL;
  const policyOid = o.policyOid ?? DEFAULT_POLICY_OID;
  const hashAlg = o.hashAlg ?? "sha256";

  const inputErr = checkInputs({ data, stream, digest });
  if (inputErr) return fail(1, "usage", "input", inputErr);
  const spec = hashSpecByName(hashAlg);
  if (!spec) return fail(1, "usage", "input", `Unsupported hash algorithm: ${hashAlg} (use sha256, sha384, or sha512)`);
  if (isGiven(digest) && digest.byteLength !== spec.size) {
    return fail(1, "usage", "input", `Digest length ${digest.byteLength} does not match ${spec.label} (${spec.size} bytes)`);
  }
  if (!isHttpUrl(tsaUrl)) return fail(1, "usage", "input", "Invalid tsaUrl: unsupported URL scheme");
  if (isGiven(transport) && typeof transport !== "function") return fail(1, "usage", "input", "transport must be a function");
  let timeout;
  try {
    timeout = normalizeTimeout(o.timeout);
  } catch (err) {
    return fail(1, "usage", "input", err.message);
  }

  let messageDigest;
  try {
    messageDigest = await hashInput({ data, stream, digest }, spec.name);
  } catch (err) {
    return fail(1, "io", "input", `Cannot read input stream: ${err?.message ?? err}`);
  }

  // 64-bit positive nonce with bit 62 set (always 16 hex digits)
  const nonceBytes = crypto.randomBytes(8);
  nonceBytes[0] = (nonceBytes[0] & 0x7f) | 0x40;
  const nonceHex = nonceBytes.toString("hex");
  const nonce = BigInt(`0x${nonceHex}`);

  let reqDer;
  try {
    reqDer = buildTimeStampRequest(messageDigest, spec.oid, policyOid, nonce);
  } catch (err) {
    return fail(1, "usage", "input", `Invalid request parameters (policy OID '${policyOid}'?): ${err.message}`);
  }

  let respDer;
  try {
    respDer = await fetchBytes(transport, "POST", tsaUrl, MAX_HTTP_BYTES, timeout, reqDer, "application/timestamp-query");
  } catch (err) {
    return fail(1, "transport", "http", `TSA HTTP request failed: ${err.message}`);
  }

  let pt;
  try {
    assertStrictDer(respDer);
    const resp = parseTimeStampResp(respDer);
    res.status = pkiStatusLabel(resp.status);
    if (resp.status !== 0 && resp.status !== 1) {
      const fi = resp.failInfo.length ? resp.failInfo.join(",") : "none";
      const st = resp.statusText.length ? resp.statusText.join("; ") : "none";
      return fail(2, "verification", "response", `TSA rejected request: status=${res.status}, failInfo=${fi}, statusString=${st}`);
    }
    pt = parseToken(respDer);
    const signer = findSigner(pt);
    verifyCmsSignature(pt, signer);
    const tst = pt.tst;
    if (tst.nonce === null || tst.nonce !== nonce) {
      throw new VerificationError(`Nonce mismatch: expected=${nonceHex} got=${tst.nonce === null ? "none" : bigintToHex(tst.nonce)}`);
    }
    if (tst.policy !== policyOid) throw new VerificationError(`Policy mismatch: expected=${policyOid} got=${tst.policy}`);
    if (tst.messageImprint.hashAlgorithm !== spec.oid || !timingSafeEq(tst.messageImprint.hashedMessage, messageDigest)) {
      throw new VerificationError("messageImprint mismatch in TSA response");
    }
  } catch (err) {
    if (err instanceof VerificationError) return fail(2, "verification", "response", `Invalid TSA response: ${err.message}`);
    return fail(2, "verification", "response", `Malformed TimeStampResp: ${err?.message ?? err}`);
  }

  const tst = pt.tst;
  res.ok = true;
  res.exitCode = 0;
  res.policy = tst.policy;
  res.hashAlgorithm = spec.label;
  res.imprint = messageDigest.toString("hex");
  res.nonce = nonceHex;
  res.serial = bigintToHex(tst.serialNumber);
  res.genTime = isoMillis(tst.genTime);
  res.accuracy = formatAccuracy(tst.accuracy);
  res.tokenSize = pt.tokenDer.length;
  res.tokenDer = pt.tokenDer;
  res.error = null;
  return res;
}
