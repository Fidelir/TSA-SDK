package com.fidelir.tsa;

import com.fidelir.tsa.Cms.TimeStampResp;
import com.fidelir.tsa.Cms.TstInfo;
import com.fidelir.tsa.Der.VerificationException;
import com.fidelir.tsa.Models.StampOptions;
import com.fidelir.tsa.Models.StampResult;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.time.Duration;

import static com.fidelir.tsa.Der.fail;

/** RFC 3161 timestamp request with full validation of the TSA response. */
final class Client {

    private static final SecureRandom RNG = new SecureRandom();

    private Client() {}

    private static StampResult reject(int exit, String category, String step, String msg, String status) {
        StampResult r = StampResult.fail(exit, category, step, msg);
        r.status = status;
        return r;
    }

    private static String rejectionMessage(String status, TimeStampResp r) {
        String failInfo = r.failInfo.isEmpty() ? "none" : String.join(",", r.failInfo);
        String text = r.statusText.isEmpty() ? "none" : String.join("; ", r.statusText);
        return "TSA rejected request: status=" + status + ", failInfo=" + failInfo + ", statusString=" + text;
    }

    static StampResult stamp(StampOptions o) {
        if (o == null || Verifier.inputCount(o.data, o.stream, o.digest) != 1) {
            return reject(1, "usage", "input", "Specify exactly one of data, stream, or digest", null);
        }
        String alg = o.hashAlg != null ? o.hashAlg : "sha256";
        HashSpec h = HashSpec.byName(alg);
        if (h == null) return reject(1, "usage", "input", "Unsupported hash algorithm: " + alg + " (use sha256, sha384, or sha512)", null);
        if (o.digest != null && o.digest.length != h.size) {
            return reject(1, "usage", "input", "Digest length " + o.digest.length + " does not match " + h.label + " (" + h.size + " bytes)", null);
        }
        String tsaUrl = o.tsaUrl != null ? o.tsaUrl : Config.DEFAULT_TSA_URL;
        if (!Net.isHttpUrl(tsaUrl)) return reject(1, "usage", "input", "Invalid tsaUrl: unsupported URL scheme", null);
        Duration timeout;
        try {
            timeout = Verifier.normalizeTimeout(o.timeout);
        } catch (IllegalArgumentException e) {
            return reject(1, "usage", "input", e.getMessage(), null);
        }
        String policy = o.policyOid != null ? o.policyOid : Config.DEFAULT_POLICY_OID;
        byte[] policyDer;
        try {
            policyDer = Der.encodeOid(policy);
        } catch (IllegalArgumentException e) {
            return reject(1, "usage", "input", "Invalid request parameters (policy OID '" + policy + "'?): " + e.getMessage(), null);
        }

        byte[] digest;
        try {
            digest = h.hashInput(o.data, o.stream, o.digest);
        } catch (Der.InputReadException e) {
            return reject(1, "io", "input", e.getMessage(), null);
        }

        byte[] rnd = new byte[8];
        RNG.nextBytes(rnd);
        rnd[0] = (byte) ((rnd[0] & 0x7f) | 0x40);
        BigInteger nonce = new BigInteger(1, rnd);
        String nonceHex = Der.hex(rnd);

        byte[] req = Der.seq(
                new byte[] {0x02, 0x01, 0x01},
                Der.seq(Der.seq(Der.encodeOid(h.oid), new byte[] {0x05, 0x00}), Der.tlv(0x04, digest)),
                policyDer,
                Der.uint(nonce),
                new byte[] {0x01, 0x01, (byte) 0xff});

        Net net = new Net(false, false, timeout, o.transport);
        byte[] respDer;
        try {
            respDer = net.fetch("POST", tsaUrl, Config.MAX_HTTP_BYTES, req, "application/timestamp-query");
        } catch (TransportException e) {
            return reject(1, "transport", "http", "TSA HTTP request failed: " + e.getMessage(), null);
        }

        try {
            Der.assertStrict(respDer);
        } catch (VerificationException e) {
            return reject(2, "verification", "response", "Invalid TSA response: " + e.getMessage(), null);
        }
        TimeStampResp resp;
        try {
            resp = TimeStampResp.parse(respDer);
        } catch (VerificationException e) {
            return reject(2, "verification", "response", "Malformed TimeStampResp: " + e.getMessage(), null);
        }
        String status = TimeStampResp.statusName(resp.status);
        if (resp.status != 0 && resp.status != 1) return reject(2, "verification", "response", rejectionMessage(status, resp), status);

        try {
            Verifier.ParsedToken pt = Verifier.parseToken(respDer);
            Verifier.verifyCmsSignature(pt, Verifier.findSigner(pt));
            TstInfo tst = pt.tst();
            if (tst.nonce == null || !tst.nonce.equals(nonce)) {
                throw fail("Nonce mismatch: expected=" + nonceHex + " got=" + (tst.nonce != null ? Der.intHex(tst.nonce) : "none"));
            }
            if (!tst.policy.equals(policy)) throw fail("Policy mismatch: expected=" + policy + " got=" + tst.policy);
            if (!tst.imprintAlg.equals(h.oid) || !Verifier.ctEq(tst.hashedMessage, digest)) throw fail("messageImprint mismatch in TSA response");
            StampResult r = new StampResult();
            r.ok = true;
            r.exitCode = 0;
            r.status = status;
            r.policy = tst.policy;
            r.hashAlgorithm = h.label;
            r.imprint = Der.hex(digest);
            r.nonce = nonceHex;
            r.serial = Der.intHex(tst.serial);
            r.genTime = Der.fmtMillis(tst.genTime);
            r.accuracy = Cms.Accuracy.format(tst.accuracy);
            r.tokenSize = pt.tokenDer().length;
            r.tokenDer = pt.tokenDer();
            return r;
        } catch (VerificationException e) {
            return reject(2, "verification", "response", "Invalid TSA response: " + e.getMessage(), status);
        } catch (RuntimeException e) {
            return reject(2, "verification", "response", "Invalid TSA response: Internal error: " + e, status);
        }
    }
}
