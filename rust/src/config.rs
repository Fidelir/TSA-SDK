//! Shared SDK constants and defaults for Fidelir Public TSA.

use std::time::Duration;

pub const VERSION: &str = "1.0.0";
pub const DEFAULT_TSA_URL: &str = "https://trust.fidelir.com/tsa";
pub const DEFAULT_POLICY_OID: &str = "0.4.0.2023.1.1";
pub const DEFAULT_CA_URL: &str = "https://trust.fidelir.com/cer/root.cer";
pub const DEFAULT_OCSP_URL: &str = "https://trust.fidelir.com/ocsp/root";
pub const DEFAULT_CRL_URL: &str = "https://trust.fidelir.com/crl/root.crl";
/// SHA-256 of the SubjectPublicKeyInfo DER of the Fidelir Trust Services Root CA.
pub const DEFAULT_ROOT_SPKI_PIN: &str = "5ca9772d54a693cb7cbe9f44339b9d133b38cb3897c3ba1217f4438460f10dfd";
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) const USER_AGENT: &str = "fidelir-tsa-rust/1.0";
pub(crate) const MAX_TIMEOUT: Duration = Duration::from_secs(600);
pub(crate) const CLOCK_SKEW_SECS: i64 = 300;
pub(crate) const MAX_HTTP_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_CRL_HTTP_BYTES: usize = 10 * 1024 * 1024;
pub(crate) const MAX_AIA_FETCHES: usize = 4;
pub(crate) const MAX_CHAIN_INTERMEDIATES: usize = 8;
pub(crate) const MAX_DER_DEPTH: usize = 32;
pub(crate) const MIN_RSA_BITS: usize = 2048;
pub(crate) const MAX_RSA_BITS: usize = 8192;

pub(crate) const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
pub(crate) const OID_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
pub(crate) const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
pub(crate) const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
pub(crate) const OID_SIGNING_CERT_V2: &str = "1.2.840.113549.1.9.16.2.47";
pub(crate) const OID_SHA1: &str = "1.3.14.3.2.26";
pub(crate) const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
pub(crate) const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
pub(crate) const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";
pub(crate) const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
pub(crate) const OID_RSA_SHA256: &str = "1.2.840.113549.1.1.11";
pub(crate) const OID_RSA_SHA384: &str = "1.2.840.113549.1.1.12";
pub(crate) const OID_RSA_SHA512: &str = "1.2.840.113549.1.1.13";
pub(crate) const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
pub(crate) const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
pub(crate) const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
pub(crate) const OID_ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";
pub(crate) const OID_P256: &str = "1.2.840.10045.3.1.7";
pub(crate) const OID_P384: &str = "1.3.132.0.34";
pub(crate) const OID_P521: &str = "1.3.132.0.35";
pub(crate) const OID_EXT_SKI: &str = "2.5.29.14";
pub(crate) const OID_EXT_KEY_USAGE: &str = "2.5.29.15";
pub(crate) const OID_EXT_BASIC_CONSTRAINTS: &str = "2.5.29.19";
pub(crate) const OID_EXT_DELTA_CRL: &str = "2.5.29.27";
pub(crate) const OID_EXT_IDP: &str = "2.5.29.28";
pub(crate) const OID_EXT_CDP: &str = "2.5.29.31";
pub(crate) const OID_EXT_EKU: &str = "2.5.29.37";
pub(crate) const OID_EXT_AIA: &str = "1.3.6.1.5.5.7.1.1";
pub(crate) const OID_AD_OCSP: &str = "1.3.6.1.5.5.7.48.1";
pub(crate) const OID_AD_CA_ISSUERS: &str = "1.3.6.1.5.5.7.48.2";
pub(crate) const OID_OCSP_BASIC: &str = "1.3.6.1.5.5.7.48.1.1";
pub(crate) const OID_OCSP_NOCHECK: &str = "1.3.6.1.5.5.7.48.1.5";
pub(crate) const OID_EKU_TIMESTAMPING: &str = "1.3.6.1.5.5.7.3.8";
pub(crate) const OID_EKU_OCSP_SIGNING: &str = "1.3.6.1.5.5.7.3.9";
