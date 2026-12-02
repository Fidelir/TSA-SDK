package com.fidelir.tsa;

import java.time.Duration;

/**
 * SDK version, public defaults and internal limits (docs/sdk-contract.md).
 */
public final class Config {

    public static final String VERSION = "1.0.0";
    public static final String DEFAULT_TSA_URL = "https://trust.fidelir.com/tsa";
    public static final String DEFAULT_POLICY_OID = "0.4.0.2023.1.1";
    public static final String DEFAULT_CA_URL = "https://trust.fidelir.com/cer/root.cer";
    public static final String DEFAULT_OCSP_URL = "https://trust.fidelir.com/ocsp/root";
    public static final String DEFAULT_CRL_URL = "https://trust.fidelir.com/crl/root.crl";
    /** SHA-256 of the SubjectPublicKeyInfo DER of the Fidelir Trust Services Root CA. */
    public static final String DEFAULT_ROOT_SPKI_PIN = "5ca9772d54a693cb7cbe9f44339b9d133b38cb3897c3ba1217f4438460f10dfd";
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(15);

    static final String USER_AGENT = "fidelir-tsa-java/1.0";
    static final Duration MAX_TIMEOUT = Duration.ofSeconds(600);
    static final Duration CLOCK_SKEW = Duration.ofMinutes(5);
    static final int MAX_HTTP_BYTES = 2 * 1024 * 1024;
    static final int MAX_CRL_HTTP_BYTES = 10 * 1024 * 1024;
    static final int MAX_AIA_FETCHES = 4;
    static final int MAX_CHAIN_INTERMEDIATES = 8;
    static final int MAX_DER_DEPTH = 32;
    static final int MIN_RSA_BITS = 2048;
    static final int MAX_RSA_BITS = 8192;

    private Config() {}
}
