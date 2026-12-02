<?php

declare(strict_types=1);

namespace Fidelir\Tsa;

/** SDK version, public defaults and internal limits (docs/sdk-contract.md). */
final class Config
{
    public const VERSION = '1.0.0';
    public const DEFAULT_TSA_URL = 'https://trust.fidelir.com/tsa';
    public const DEFAULT_POLICY_OID = '0.4.0.2023.1.1';
    public const DEFAULT_CA_URL = 'https://trust.fidelir.com/cer/root.cer';
    /** SHA-256 of the SubjectPublicKeyInfo DER of the Fidelir Trust Services Root CA. */
    public const DEFAULT_ROOT_SPKI_PIN = '5ca9772d54a693cb7cbe9f44339b9d133b38cb3897c3ba1217f4438460f10dfd';
    public const DEFAULT_OCSP_URL = 'https://trust.fidelir.com/ocsp/root';
    public const DEFAULT_CRL_URL = 'https://trust.fidelir.com/crl/root.crl';
    /** Seconds per HTTP request. */
    public const DEFAULT_TIMEOUT = 15;

    /** @internal */
    public const USER_AGENT = 'fidelir-tsa-php/1.0';
    /** @internal */
    public const MAX_TIMEOUT = 600;
    /** @internal */
    public const CLOCK_SKEW = 300;
    /** @internal */
    public const MAX_HTTP_BYTES = 2 * 1024 * 1024;
    /** @internal */
    public const MAX_CRL_HTTP_BYTES = 10 * 1024 * 1024;
    /** @internal */
    public const MAX_AIA_FETCHES = 4;
    /** @internal */
    public const MAX_CHAIN_INTERMEDIATES = 8;
    /** @internal */
    public const MAX_DER_DEPTH = 32;
    /** @internal */
    public const MIN_RSA_BITS = 2048;
    /** @internal */
    public const MAX_RSA_BITS = 8192;
}

/** @internal */
final class Oid
{
    public const SIGNED_DATA = '1.2.840.113549.1.7.2';
    public const TST_INFO = '1.2.840.113549.1.9.16.1.4';
    public const CONTENT_TYPE = '1.2.840.113549.1.9.3';
    public const MESSAGE_DIGEST = '1.2.840.113549.1.9.4';
    public const SIGNING_CERT_V2 = '1.2.840.113549.1.9.16.2.47';
    public const SHA1 = '1.3.14.3.2.26';
    public const SHA256 = '2.16.840.1.101.3.4.2.1';
    public const SHA384 = '2.16.840.1.101.3.4.2.2';
    public const SHA512 = '2.16.840.1.101.3.4.2.3';
    public const RSA_ENCRYPTION = '1.2.840.113549.1.1.1';
    public const RSA_SHA256 = '1.2.840.113549.1.1.11';
    public const RSA_SHA384 = '1.2.840.113549.1.1.12';
    public const RSA_SHA512 = '1.2.840.113549.1.1.13';
    public const EC_PUBLIC_KEY = '1.2.840.10045.2.1';
    public const ECDSA_SHA256 = '1.2.840.10045.4.3.2';
    public const ECDSA_SHA384 = '1.2.840.10045.4.3.3';
    public const ECDSA_SHA512 = '1.2.840.10045.4.3.4';
    public const P256 = '1.2.840.10045.3.1.7';
    public const P384 = '1.3.132.0.34';
    public const P521 = '1.3.132.0.35';
    public const EXT_SKI = '2.5.29.14';
    public const EXT_KEY_USAGE = '2.5.29.15';
    public const EXT_BASIC_CONSTRAINTS = '2.5.29.19';
    public const EXT_DELTA_CRL = '2.5.29.27';
    public const EXT_IDP = '2.5.29.28';
    public const EXT_CDP = '2.5.29.31';
    public const EXT_EKU = '2.5.29.37';
    public const EXT_AIA = '1.3.6.1.5.5.7.1.1';
    public const AD_OCSP = '1.3.6.1.5.5.7.48.1';
    public const AD_CA_ISSUERS = '1.3.6.1.5.5.7.48.2';
    public const OCSP_BASIC = '1.3.6.1.5.5.7.48.1.1';
    public const OCSP_NO_CHECK = '1.3.6.1.5.5.7.48.1.5';
    public const EKU_TIME_STAMPING = '1.3.6.1.5.5.7.3.8';
    public const EKU_OCSP_SIGNING = '1.3.6.1.5.5.7.3.9';
}
