package com.fidelir.tsa;

/**
 * Stateless, in-memory SDK facade for Fidelir Public TSA (RFC 3161 stamp &amp; local verification).
 * Never touches the filesystem or environment, never prints, and never throws for usage, transport or
 * verification failures: every outcome is reported in the returned result. Safe to call concurrently.
 */
public final class FidelirTsa {

    private FidelirTsa() {}

    /** Requests a TimeStampToken; on success the DER token is in {@link Models.StampResult#tokenDer}. */
    public static Models.StampResult stamp(Models.StampOptions options) {
        return Client.stamp(options);
    }

    /** Verifies a TimeStampToken across all 7 mandatory checks. */
    public static Models.VerifyResult verify(Models.VerifyOptions options) {
        return Verifier.verify(options);
    }
}
