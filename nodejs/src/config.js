export const VERSION = "1.0.0";
export const DEFAULT_TSA_URL = "https://trust.fidelir.com/tsa";
export const DEFAULT_POLICY_OID = "0.4.0.2023.1.1";
export const DEFAULT_CA_URL = "https://trust.fidelir.com/cer/root.cer";
// SHA-256 of SubjectPublicKeyInfo DER of Fidelir Trust Services Root CA
export const DEFAULT_ROOT_SPKI_PIN = "5ca9772d54a693cb7cbe9f44339b9d133b38cb3897c3ba1217f4438460f10dfd";
export const DEFAULT_OCSP_URL = "https://trust.fidelir.com/ocsp/root";
export const DEFAULT_CRL_URL = "https://trust.fidelir.com/crl/root.crl";
export const USER_AGENT = "fidelir-tsa-nodejs/1.0";

export const DEFAULT_TIMEOUT = 15; // seconds
export const MAX_TIMEOUT = 600;
export const MAX_HTTP_BYTES = 2 * 1024 * 1024; // TSA / CA / OCSP / AIA
export const MAX_CRL_HTTP_BYTES = 10 * 1024 * 1024;
export const MAX_AIA_FETCHES = 4;
export const MAX_CHAIN_INTERMEDIATES = 8;
export const MAX_DER_DEPTH = 32;
export const MIN_RSA_BITS = 2048;
export const MAX_RSA_BITS = 8192;
export const CLOCK_SKEW_MS = 5 * 60 * 1000;

export const OID_SIGNED_DATA = "1.2.840.113549.1.7.2";
export const OID_TST_INFO = "1.2.840.113549.1.9.16.1.4";
export const OID_CONTENT_TYPE = "1.2.840.113549.1.9.3";
export const OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
export const OID_SIGNING_CERT_V2 = "1.2.840.113549.1.9.16.2.47";

export const OID_SHA1 = "1.3.14.3.2.26";
export const OID_SHA256 = "2.16.840.1.101.3.4.2.1";
export const OID_SHA384 = "2.16.840.1.101.3.4.2.2";
export const OID_SHA512 = "2.16.840.1.101.3.4.2.3";

export const OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1";
export const OID_RSA_SHA256 = "1.2.840.113549.1.1.11";
export const OID_RSA_SHA384 = "1.2.840.113549.1.1.12";
export const OID_RSA_SHA512 = "1.2.840.113549.1.1.13";
export const OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2";
export const OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3";
export const OID_ECDSA_SHA512 = "1.2.840.10045.4.3.4";

export const OID_EXT_SKI = "2.5.29.14";
export const OID_EXT_KEY_USAGE = "2.5.29.15";
export const OID_EXT_BASIC_CONSTRAINTS = "2.5.29.19";
export const OID_EXT_DELTA_CRL = "2.5.29.27";
export const OID_EXT_IDP = "2.5.29.28";
export const OID_EXT_CDP = "2.5.29.31";
export const OID_EXT_EKU = "2.5.29.37";
export const OID_EXT_AIA = "1.3.6.1.5.5.7.1.1";
export const OID_AD_OCSP = "1.3.6.1.5.5.7.48.1";
export const OID_AD_CA_ISSUERS = "1.3.6.1.5.5.7.48.2";
export const OID_OCSP_BASIC = "1.3.6.1.5.5.7.48.1.1";
export const OID_OCSP_NOCHECK = "1.3.6.1.5.5.7.48.1.5";
export const OID_EKU_TIMESTAMPING = "1.3.6.1.5.5.7.3.8";
export const OID_EKU_OCSP_SIGNING = "1.3.6.1.5.5.7.3.9";

export class VerificationError extends Error {
  constructor(message) {
    super(message);
    this.name = "VerificationError";
  }
}

export class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = "UsageError";
  }
}

export class TransportError extends Error {
  constructor(message) {
    super(message);
    this.name = "TransportError";
  }
}
