package com.fidelir.tsa;

import java.io.InputStream;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Structured SDK result models and canonical cross-language JSON serialization.
 */
public final class Models {

    private Models() {}

    public record ErrorInfo(String category, String step, String message) {}

    public record CheckResult(boolean passed, String detail) {}

    public record RevocationInfo(
            String method,
            String status,
            String source,
            String thisUpdate,
            String nextUpdate,
            boolean fallbackUsed
    ) {}

    /** Stamp options. Exactly one of {@code data} / {@code stream} / {@code digest} is required. */
    public static final class StampOptions {
        public byte[] data;
        /** Read to EOF; never closed by the SDK. */
        public InputStream stream;
        /** Precomputed digest; its length must match {@code hashAlg}. */
        public byte[] digest;
        /** sha256 (default) | sha384 | sha512. */
        public String hashAlg = "sha256";
        public String tsaUrl = Config.DEFAULT_TSA_URL;
        public String policyOid = Config.DEFAULT_POLICY_OID;
        /** Per HTTP request (default 15 s, max 600 s). */
        public Duration timeout = Config.DEFAULT_TIMEOUT;
        /** null = built-in transport. */
        public Transport transport;
    }

    /** Verification options. {@code token} and exactly one of {@code data} / {@code stream} / {@code digest} are required. */
    public static final class VerifyOptions {
        /** DER TimeStampToken or TimeStampResp. */
        public byte[] token;
        public byte[] data;
        /** Read to EOF; never closed by the SDK. */
        public InputStream stream;
        public byte[] digest;
        /** Expected nonce (hex); null = unchecked, an empty string is a usage error. */
        public String nonce;
        public String policyOid = Config.DEFAULT_POLICY_OID;
        /** Trust anchor (DER/PEM). null = fetch and SPKI-pin the Fidelir Root CA. */
        public byte[] ca;
        public String ocspUrl;
        public String crlUrl;
        /** Revocation from this CRL; AIA fetching disabled. */
        public byte[] offlineCrl;
        /** No network at all; requires {@code ca} and {@code offlineCrl}. */
        public boolean offline;
        /** Allow plain-HTTP certificate-embedded URLs (AIA, CRL DP). */
        public boolean allowHttp;
        /** Allow certificate-embedded URLs that resolve to non-public addresses. */
        public boolean allowPrivateNetwork;
        /** Per HTTP request (default 15 s, max 600 s). */
        public Duration timeout = Config.DEFAULT_TIMEOUT;
        /** null = built-in transport. */
        public Transport transport;
    }

    public static final class StampResult {
        public boolean ok;
        public int exitCode;
        public String status;
        public String policy;
        public String hashAlgorithm;
        public String imprint;
        public String nonce;
        public String serial;
        public String genTime;
        public String accuracy;
        public int tokenSize;
        /** The DER TimeStampToken on success (not serialized unless requested as base64). */
        public byte[] tokenDer;
        public ErrorInfo error;

        public static StampResult fail(int exitCode, String category, String step, String message) {
            StampResult r = new StampResult();
            r.ok = false;
            r.exitCode = exitCode;
            r.error = new ErrorInfo(category, step, message);
            return r;
        }

        public String toJson() {
            return toJson(false);
        }

        public String toJson(boolean includeTokenBase64) {
            List<String> fields = new ArrayList<>();
            fields.add("  \"ok\": " + ok);
            fields.add("  \"exitCode\": " + exitCode);
            fields.add("  \"status\": " + jsonStr(status));
            fields.add("  \"policy\": " + jsonStr(policy));
            fields.add("  \"hashAlgorithm\": " + jsonStr(hashAlgorithm));
            fields.add("  \"imprint\": " + jsonStr(imprint));
            fields.add("  \"nonce\": " + jsonStr(nonce));
            fields.add("  \"serial\": " + jsonStr(serial));
            fields.add("  \"genTime\": " + jsonStr(genTime));
            fields.add("  \"accuracy\": " + jsonStr(accuracy));
            fields.add("  \"tokenSize\": " + tokenSize);
            fields.add("  \"error\": " + jsonError(error));
            if (includeTokenBase64 && tokenDer != null) {
                fields.add("  \"tokenBase64\": " + jsonStr(Base64.getEncoder().encodeToString(tokenDer)));
            }
            return "{\n" + String.join(",\n", fields) + "\n}";
        }
    }

    public static final class VerifyResult {
        public boolean valid;
        public int exitCode = 2;
        public String serial;
        public String genTime;
        public String policy;
        public String hashAlgorithm;
        public String imprint;
        public String nonce;
        public Integer chainLength;
        public String rootSubject;
        public RevocationInfo revocation;
        public final Map<String, CheckResult> checks = new LinkedHashMap<>();
        public final List<String> warnings = new ArrayList<>();
        public ErrorInfo error;

        public static VerifyResult fail(int exitCode, String category, String step, String message) {
            VerifyResult r = new VerifyResult();
            r.valid = false;
            r.exitCode = exitCode;
            r.error = new ErrorInfo(category, step, message);
            return r;
        }

        public String toJson() {
            List<String> fields = new ArrayList<>();
            fields.add("  \"valid\": " + valid);
            fields.add("  \"exitCode\": " + exitCode);
            fields.add("  \"serial\": " + jsonStr(serial));
            fields.add("  \"genTime\": " + jsonStr(genTime));
            fields.add("  \"policy\": " + jsonStr(policy));
            fields.add("  \"hashAlgorithm\": " + jsonStr(hashAlgorithm));
            fields.add("  \"imprint\": " + jsonStr(imprint));
            fields.add("  \"nonce\": " + jsonStr(nonce));
            fields.add("  \"chainLength\": " + (chainLength == null ? "null" : chainLength));
            fields.add("  \"rootSubject\": " + jsonStr(rootSubject));
            fields.add("  \"revocation\": " + jsonRevocation(revocation));
            fields.add("  \"checks\": " + jsonChecks(checks));
            fields.add("  \"warnings\": " + jsonStrList(warnings));
            fields.add("  \"error\": " + jsonError(error));
            return "{\n" + String.join(",\n", fields) + "\n}";
        }
    }

    static String jsonStr(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder(s.length() + 2);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static String jsonError(ErrorInfo err) {
        if (err == null) return "null";
        return "{\n"
                + "    \"category\": " + jsonStr(err.category()) + ",\n"
                + "    \"step\": " + jsonStr(err.step()) + ",\n"
                + "    \"message\": " + jsonStr(err.message()) + "\n"
                + "  }";
    }

    private static String jsonRevocation(RevocationInfo rev) {
        if (rev == null) return "null";
        return "{\n"
                + "    \"method\": " + jsonStr(rev.method()) + ",\n"
                + "    \"status\": " + jsonStr(rev.status()) + ",\n"
                + "    \"source\": " + jsonStr(rev.source()) + ",\n"
                + "    \"thisUpdate\": " + jsonStr(rev.thisUpdate()) + ",\n"
                + "    \"nextUpdate\": " + jsonStr(rev.nextUpdate()) + ",\n"
                + "    \"fallbackUsed\": " + rev.fallbackUsed() + "\n"
                + "  }";
    }

    private static String jsonChecks(Map<String, CheckResult> checks) {
        if (checks.isEmpty()) return "{}";
        List<String> entries = new ArrayList<>();
        for (Map.Entry<String, CheckResult> e : checks.entrySet()) {
            CheckResult c = e.getValue();
            entries.add("    " + jsonStr(e.getKey()) + ": {\n"
                    + "      \"passed\": " + c.passed() + ",\n"
                    + "      \"detail\": " + jsonStr(c.detail()) + "\n"
                    + "    }");
        }
        return "{\n" + String.join(",\n", entries) + "\n  }";
    }

    private static String jsonStrList(List<String> list) {
        if (list.isEmpty()) return "[]";
        List<String> entries = new ArrayList<>();
        for (String s : list) {
            entries.add("    " + jsonStr(s));
        }
        return "[\n" + String.join(",\n", entries) + "\n  ]";
    }
}
