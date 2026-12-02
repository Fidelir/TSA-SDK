// Canonical result models & JSON serializers for Fidelir Public TSA SDK

export function errorInfo(category, step, message) {
  return { category, step, message };
}

/**
 * @typedef {Object} StampResult
 * @property {boolean} ok
 * @property {number} exitCode
 * @property {string|null} status
 * @property {string|null} policy
 * @property {string|null} hashAlgorithm
 * @property {string|null} imprint
 * @property {string|null} nonce
 * @property {string|null} serial
 * @property {string|null} genTime
 * @property {string|null} accuracy
 * @property {number} tokenSize
 * @property {Buffer|null} tokenDer   (non-enumerable; use stampResultToJson({includeTokenBase64:true}) to serialize)
 * @property {{category:string,step:string,message:string}|null} error
 */
export function newStampResult() {
  const r = {
    ok: false,
    exitCode: 2,
    status: null,
    policy: null,
    hashAlgorithm: null,
    imprint: null,
    nonce: null,
    serial: null,
    genTime: null,
    accuracy: null,
    tokenSize: 0,
    error: null,
  };
  Object.defineProperty(r, "tokenDer", { value: null, writable: true, enumerable: false });
  return r;
}

/** Serialize a StampResult; token base64 is opt-in. */
export function stampResultToJson(result, { includeTokenBase64 = false, indent = 2 } = {}) {
  const obj = { ...result };
  if (includeTokenBase64 && result.tokenDer) obj.tokenBase64 = Buffer.from(result.tokenDer).toString("base64");
  return JSON.stringify(obj, null, indent);
}

/**
 * @typedef {Object} VerifyResult
 * @property {boolean} valid
 * @property {number} exitCode
 * @property {string|null} serial
 * @property {string|null} genTime
 * @property {string|null} policy
 * @property {string|null} hashAlgorithm
 * @property {string|null} imprint
 * @property {string|null} nonce
 * @property {number|null} chainLength
 * @property {string|null} rootSubject
 * @property {{method:string,status:string,source:string,thisUpdate:string|null,nextUpdate:string|null,fallbackUsed:boolean}|null} revocation
 * @property {Object<string,{passed:boolean,detail:string}>} checks
 * @property {string[]} warnings
 * @property {{category:string,step:string,message:string}|null} error
 */
export function newVerifyResult() {
  return {
    valid: false,
    exitCode: 2,
    serial: null,
    genTime: null,
    policy: null,
    hashAlgorithm: null,
    imprint: null,
    nonce: null,
    chainLength: null,
    rootSubject: null,
    revocation: null,
    checks: {},
    warnings: [],
    error: null,
  };
}

export function verifyResultToJson(result, { indent = 2 } = {}) {
  return JSON.stringify(result, null, indent);
}
