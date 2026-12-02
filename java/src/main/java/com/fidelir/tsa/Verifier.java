package com.fidelir.tsa;

import com.fidelir.tsa.Cert.PubKey;
import com.fidelir.tsa.Cert.SigAlg;
import com.fidelir.tsa.Cms.CmsAttr;
import com.fidelir.tsa.Cms.SignerInfo;
import com.fidelir.tsa.Cms.TstInfo;
import com.fidelir.tsa.Der.Node;
import com.fidelir.tsa.Der.VerificationException;
import com.fidelir.tsa.Models.CheckResult;
import com.fidelir.tsa.Models.ErrorInfo;
import com.fidelir.tsa.Models.RevocationInfo;
import com.fidelir.tsa.Models.VerifyOptions;
import com.fidelir.tsa.Models.VerifyResult;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import static com.fidelir.tsa.Der.fail;

/** Local RFC 3161 verification: 7 mandatory checks, entirely in memory. */
final class Verifier {

    private Verifier() {}

    private static final Pattern NONCE_RE = Pattern.compile("(0[xX])?[0-9a-fA-F]{1,256}");
    private static final Set<String> CHECK_STEPS = Set.of(
            "structure", "cmsSignature", "messageImprint", "policyAndNonce", "tsuProfile", "certChain", "revocation");

    static boolean ctEq(byte[] a, byte[] b) {
        return MessageDigest.isEqual(a, b);
    }

    static Duration normalizeTimeout(Duration t) {
        if (t == null) return Config.DEFAULT_TIMEOUT;
        if (t.isNegative() || t.isZero() || t.compareTo(Config.MAX_TIMEOUT) > 0) {
            throw new IllegalArgumentException("timeout must be positive and at most " + Config.MAX_TIMEOUT.toSeconds() + "s");
        }
        return t;
    }

    static int inputCount(Object a, Object b, Object c) {
        return (a == null ? 0 : 1) + (b == null ? 0 : 1) + (c == null ? 0 : 1);
    }

    // ── Steps 1–2: structure and CMS signature (shared with stamp) ──────────

    record ParsedToken(byte[] tokenDer, byte[] tstDer, SignerInfo si, TstInfo tst, List<Cert> certs) {}

    /** Structure step: strict DER, TimeStampResp unwrapping, SignedData/TSTInfo shape, canonical genTime. */
    static ParsedToken parseToken(byte[] raw) {
        Der.assertStrict(raw);
        Node top = Der.readOne(raw, "Token");
        if (!top.isUniv(Node.SEQUENCE) || !top.constructed) throw fail("Token is not a DER SEQUENCE");
        byte[] tokenDer = raw;
        List<Node> kids = top.children("Token");
        if (!kids.isEmpty() && kids.get(0).isUniv(Node.SEQUENCE)) {
            Cms.TimeStampResp resp = Cms.TimeStampResp.parse(raw);
            if (resp.status != 0 && resp.status != 1) {
                throw fail("TimeStampResp status is not granted (" + Cms.TimeStampResp.statusName(resp.status) + ")");
            }
            if (resp.token == null) throw fail("TimeStampResp contains no timeStampToken");
            tokenDer = resp.token;
        }
        Cms.SignedData sd = Cms.SignedData.parse(tokenDer);
        if (!sd.eContentType.equals(Oid.TST_INFO)) throw fail("encapContentInfo is not id-ct-TSTInfo (" + sd.eContentType + ")");
        if (sd.eContent == null) throw fail("encapContentInfo has no eContent");
        Der.assertStrict(sd.eContent);
        TstInfo tst = TstInfo.parse(sd.eContent);
        if (tst.version != 1) throw fail("TSTInfo.version must be v1, got " + tst.version);
        if (sd.signerInfos.size() != 1) throw fail("Expected 1 SignerInfo, got " + sd.signerInfos.size());
        SignerInfo si = SignerInfo.parse(sd.signerInfos.get(0));
        if (si.signedAttrs != null) Der.assertStrict(si.signedAttrs);
        List<Cert> certs = new ArrayList<>();
        for (byte[] c : sd.certificates) {
            try {
                certs.add(Cert.parse(c));
            } catch (VerificationException e) {
                throw fail("Malformed embedded certificate: " + e.getMessage());
            }
        }
        return new ParsedToken(tokenDer, sd.eContent, si, tst, certs);
    }

    static Cert findSigner(ParsedToken pt) {
        if (pt.certs().isEmpty()) throw fail("SignedData contains no embedded certificates");
        SignerInfo si = pt.si();
        if (si.sidSerial != null) {
            for (Cert c : pt.certs()) {
                if (c.serial.equals(si.sidSerial) && Arrays.equals(c.issuer, si.sidIssuer)) return c;
            }
            throw fail("TSU signer certificate (serial=" + Der.intHex(si.sidSerial) + ") not found in token");
        }
        for (Cert c : pt.certs()) {
            if (c.ski != null && c.ski.length > 0 && ctEq(c.ski, si.sidSki)) return c;
        }
        throw fail("TSU signer certificate matching SKI not found in token");
    }

    private static void checkSignerKey(PubKey key, String family) {
        if ("rsa".equals(key.family())) {
            if (!family.equals("rsa")) throw fail("signatureAlgorithm requires an EC key but the signer key is not EC");
            if (key.rsaBits() < Config.MIN_RSA_BITS || key.rsaBits() > Config.MAX_RSA_BITS) {
                throw fail("RSA key size " + key.rsaBits() + " outside " + Config.MIN_RSA_BITS + "-" + Config.MAX_RSA_BITS);
            }
            return;
        }
        if ("ec".equals(key.family())) {
            if (!family.equals("ec")) throw fail("signatureAlgorithm requires an RSA key but the signer key is not RSA");
            String c = key.curve();
            if (!(Oid.P256.equals(c) || Oid.P384.equals(c) || Oid.P521.equals(c))) throw fail("Unsupported EC curve " + c);
            return;
        }
        throw fail("Unsupported signer public key type " + key.description());
    }

    private static boolean issuerSerialMatches(List<Node> isr, Cert signer) {
        if (isr.size() != 2) return false;
        try {
            List<Node> gns = isr.get(0).seq("IssuerSerial.issuer");
            if (gns.size() != 1 || !gns.get(0).isCtx(4) || !gns.get(0).constructed) return false;
            Node name = gns.get(0).explicit("directoryName");
            return Arrays.equals(name.full, signer.issuer) && isr.get(1).bigInt("IssuerSerial.serialNumber").equals(signer.serial);
        } catch (VerificationException e) {
            return false;
        }
    }

    private static void verifyEss(Node value, Cert signer, List<Cert> certs) {
        List<Node> scv2;
        try {
            scv2 = value.seq("SigningCertificateV2");
        } catch (VerificationException e) {
            throw fail("Malformed SigningCertificateV2");
        }
        if (scv2.isEmpty()) throw fail("Malformed SigningCertificateV2");
        List<Node> entries;
        try {
            entries = scv2.get(0).seq("SigningCertificateV2.certs");
        } catch (VerificationException e) {
            throw fail("Malformed SigningCertificateV2: " + e.getMessage());
        }
        if (entries.isEmpty()) throw fail("SigningCertificateV2 contains no ESSCertIDv2 entries");
        for (int idx = 0; idx < entries.size(); idx++) {
            List<Node> ess;
            try {
                ess = entries.get(idx).seq("ESSCertIDv2");
            } catch (VerificationException e) {
                throw fail("Malformed ESSCertIDv2 entry");
            }
            if (ess.isEmpty()) throw fail("Malformed ESSCertIDv2 entry");
            int k = 0;
            HashSpec h = HashSpec.SHA256;
            if (ess.get(0).isUniv(Node.SEQUENCE)) {
                String alg = ess.get(0).algOid("ESSCertIDv2.hashAlgorithm");
                h = HashSpec.byOid(alg);
                if (h == null) throw fail("Disallowed ESSCertIDv2 hash algorithm OID: " + alg);
                k++;
            }
            if (k >= ess.size()) throw fail("Malformed ESSCertIDv2 entry");
            byte[] certHash = ess.get(k++).octets("ESSCertIDv2.certHash");
            if (certHash.length != h.size) throw fail("ESSCertIDv2 certHash length does not match its hash algorithm");
            List<Node> issuerSerial = null;
            if (k < ess.size()) issuerSerial = ess.get(k++).seq("ESSCertIDv2.issuerSerial");
            if (k != ess.size()) throw fail("Malformed ESSCertIDv2 entry");
            if (idx == 0) {
                if (!ctEq(h.digest(signer.raw), certHash)) throw fail("ESSCertIDv2 certificate hash does not match TSU certificate");
                if (issuerSerial != null && !issuerSerialMatches(issuerSerial, signer)) {
                    throw fail("ESSCertIDv2 issuerSerial does not match TSU certificate");
                }
                continue;
            }
            boolean any = false;
            for (Cert c : certs) {
                if (ctEq(h.digest(c.raw), certHash)) any = true;
            }
            if (!any) throw fail("ESSCertIDv2 entry does not match any embedded certificate");
        }
    }

    private static Node pickAttr(SignerInfo si, String oid, String label) {
        List<CmsAttr> found = new ArrayList<>();
        for (CmsAttr a : si.attrs) {
            if (a.type().equals(oid)) found.add(a);
        }
        if (found.size() != 1 || found.get(0).values().size() != 1) {
            throw fail("CMS signedAttrs must contain exactly one single-valued " + label + " attribute");
        }
        return found.get(0).values().get(0);
    }

    static void verifyCmsSignature(ParsedToken pt, Cert signer) {
        SignerInfo si = pt.si();
        HashSpec h = HashSpec.byOid(si.digestAlg);
        if (h == null) throw fail("Disallowed CMS digest algorithm OID: " + si.digestAlg);
        SigAlg alg = Cert.sigByOid(si.sigAlg);
        if (alg == null) throw fail("Disallowed CMS signature algorithm OID: " + si.sigAlg);
        if (alg.hash() != null && alg.hash() != h) throw fail("CMS digestAlgorithm (" + h.id + ") mismatches signatureAlgorithm");
        checkSignerKey(signer.key, alg.family());
        if (si.signedAttrs == null || si.attrs.isEmpty()) throw fail("CMS SignerInfo missing required signedAttrs");
        Node ct = pickAttr(si, Oid.CONTENT_TYPE, "content-type");
        Node md = pickAttr(si, Oid.MESSAGE_DIGEST, "message-digest");
        Node scv2 = pickAttr(si, Oid.SIGNING_CERT_V2, "SigningCertificateV2");
        String ctOid = null;
        try {
            ctOid = ct.oid("content-type");
        } catch (VerificationException ignored) {
            // reported below
        }
        if (!Oid.TST_INFO.equals(ctOid)) throw fail("Signed content-type attribute is not id-ct-TSTInfo");
        if (!ctEq(md.octets("message-digest"), h.digest(pt.tstDer()))) throw fail("CMS message-digest does not match TSTInfo DER");
        verifyEss(scv2, signer, pt.certs());
        if (!Cert.verifyRaw(signer.key, alg.family(), h, si.signedAttrs, si.signature)) {
            throw fail("Cryptographic signature verification failed");
        }
    }

    // ── Step 5: TSU profile ─────────────────────────────────────────────────

    private static void checkTsuProfile(Cert tsu, Instant genTime) {
        if (tsu.isCa()) throw fail("TSU certificate has BasicConstraints CA=TRUE");
        if (Boolean.FALSE.equals(tsu.hasKu(Cert.KU_DIGITAL_SIGNATURE)) && Boolean.FALSE.equals(tsu.hasKu(Cert.KU_CONTENT_COMMITMENT))) {
            throw fail("TSU KeyUsage lacks digitalSignature/contentCommitment");
        }
        Cert.Ext eku = tsu.getExt(Oid.EXT_EKU);
        if (eku == null) throw fail("TSU certificate missing ExtendedKeyUsage");
        if (!eku.critical()) throw fail("TSU ExtendedKeyUsage is not marked critical");
        if (tsu.eku == null || tsu.eku.size() != 1 || !tsu.eku.get(0).equals(Oid.EKU_TIME_STAMPING)) {
            throw fail("TSU ExtendedKeyUsage must contain ONLY id-kp-timeStamping");
        }
        if (!tsu.validAt(genTime)) {
            throw fail("genTime " + Der.fmtMillis(genTime) + " outside TSU validity [" + Der.fmtSeconds(tsu.notBefore) + ", "
                    + Der.fmtSeconds(tsu.notAfter) + "]");
        }
    }

    // ── Step 6: depth-first chain building with bounded AIA caIssuers fetching ──

    /** (Skip, validated addresses to pin) for a certificate-embedded URL; records a warning when blocked. */
    private record Pins(boolean skip, List<java.net.InetAddress> addresses) {}

    private static Pins policySkip(Net net, String kind, String url, List<String> warnings) throws TransportException {
        Net.PolicyCheck check = net.policyCheck(url);
        if (check.reason() == null) return new Pins(false, check.addresses());
        warnings.add("Skipped " + kind + " URL " + url + ": " + check.reason());
        return new Pins(true, null);
    }

    private static final class ChainCtx {
        final Cert root;
        final Long rootPathLen;
        final Instant genTime;
        final boolean allowAia;
        final Net net;
        final List<String> warnings;
        final List<Cert> pool = new ArrayList<>();
        final Set<String> known = new HashSet<>();
        final Set<String> fetched = new HashSet<>();
        int budget = Config.MAX_AIA_FETCHES;
        String transportError;

        ChainCtx(Cert root, Long rootPathLen, Instant genTime, boolean allowAia, Net net, List<String> warnings) {
            this.root = root;
            this.rootPathLen = rootPathLen;
            this.genTime = genTime;
            this.allowAia = allowAia;
            this.net = net;
            this.warnings = warnings;
        }

        boolean fetchAia(Cert cur) {
            boolean added = false;
            for (String url : cur.aiaCaIssuers) {
                if (!fetched.add(url)) continue;
                byte[] raw;
                try {
                    Pins pins = policySkip(net, "AIA caIssuers", url, warnings);
                    if (pins.skip()) continue;
                    if (budget <= 0) break;
                    budget--;
                    raw = net.get(url, Config.MAX_HTTP_BYTES, pins.addresses());
                } catch (TransportException e) {
                    transportError = e.getMessage();
                    continue;
                }
                List<Cert> bundle;
                try {
                    bundle = Cert.parseBundle(raw);
                } catch (VerificationException e) {
                    warnings.add("Ignored unusable AIA caIssuers response (" + url + "): " + e.getMessage());
                    continue;
                }
                boolean fresh = false;
                for (Cert c : bundle) {
                    if (known.add(Der.hex(c.raw))) {
                        pool.add(c);
                        fresh = true;
                    }
                }
                if (fresh) {
                    warnings.add("Fetched missing intermediate CA via AIA caIssuers (" + url + ")");
                    added = true;
                }
            }
            return added;
        }

        private boolean acceptable(Cert child, Cert cand, int caBelow) {
            if (!child.issuedBy(cand)) return false;
            if (!cand.isCa() || (cand.bcPathLen != null && caBelow > cand.bcPathLen)) return false;
            if (Boolean.FALSE.equals(cand.hasKu(Cert.KU_KEY_CERT_SIGN))) return false;
            return cand.validAt(genTime);
        }

        private static boolean containsRef(List<Cert> list, Cert c) {
            for (Cert x : list) {
                if (x == c) return true;
            }
            return false;
        }

        List<Cert> dfs(Cert cur, List<Cert> chain) {
            int intermediates = chain.size() - 1;
            if (cur.issuedBy(root) && (rootPathLen == null || intermediates <= rootPathLen)) {
                List<Cert> out = new ArrayList<>(chain);
                out.add(root);
                return out;
            }
            if (intermediates >= Config.MAX_CHAIN_INTERMEDIATES) return null;
            Set<Cert> tried = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
            while (true) {
                for (Cert cand : new ArrayList<>(pool)) {
                    if (tried.contains(cand) || containsRef(chain, cand) || !Arrays.equals(cand.subject, cur.issuer)) continue;
                    tried.add(cand);
                    if (!acceptable(cur, cand, intermediates)) continue;
                    List<Cert> next = new ArrayList<>(chain);
                    next.add(cand);
                    List<Cert> found = dfs(cand, next);
                    if (found != null) return found;
                }
                if (!allowAia || !fetchAia(cur)) return null;
            }
        }
    }

    private record ChainResult(Cert issuer, int length) {}

    private static ChainResult verifyChain(Cert tsu, List<Cert> embedded, Cert root, Instant genTime, boolean allowAia, Net net,
            List<String> warnings) throws TransportException {
        if (root.bcCa == null) throw fail("Trust anchor missing BasicConstraints");
        if (!root.bcCa) throw fail("Trust anchor BasicConstraints CA is FALSE");
        if (Boolean.FALSE.equals(root.hasKu(Cert.KU_KEY_CERT_SIGN))) throw fail("Trust anchor KeyUsage missing keyCertSign");
        if (!root.validAt(genTime)) throw fail("genTime outside Root CA validity window");
        if (!root.issuedBy(root)) throw fail("Root CA self-signature invalid");
        ChainCtx ctx = new ChainCtx(root, root.bcPathLen, genTime, allowAia, net, warnings);
        ctx.known.add(Der.hex(tsu.raw));
        ctx.known.add(Der.hex(root.raw));
        for (Cert c : embedded) {
            if (ctx.known.add(Der.hex(c.raw))) ctx.pool.add(c);
        }
        List<Cert> chain = ctx.dfs(tsu, List.of(tsu));
        if (chain == null) {
            if (ctx.transportError != null) {
                throw new TransportException("Cannot build X.509 chain: AIA caIssuers fetch failed: " + ctx.transportError);
            }
            throw fail("Cannot build verified X.509 chain from TSU certificate to trust anchor");
        }
        return new ChainResult(chain.get(1), chain.size());
    }

    // ── Step 7a: OCSP (RFC 6960) ────────────────────────────────────────────

    private static String ocspStatusName(long s) {
        return switch ((int) Math.max(-1, Math.min(s, 7))) {
            case 1 -> "MALFORMED_REQUEST";
            case 2 -> "INTERNAL_ERROR";
            case 3 -> "TRY_LATER";
            case 5 -> "SIG_REQUIRED";
            case 6 -> "UNAUTHORIZED";
            default -> "status(" + s + ")";
        };
    }

    private static boolean matchesResponderId(Cert c, Node rid) {
        if (rid.cls != Node.CONTEXT) return false;
        try {
            Node inner = rid.explicit("ResponderID");
            return switch (rid.tag) {
                case 1 -> Arrays.equals(inner.full, c.subject);
                case 2 -> ctEq(HashSpec.sha1(c.spkiBits), inner.octets("KeyHash"));
                default -> false;
            };
        } catch (VerificationException e) {
            return false;
        }
    }

    private static Cert resolveOcspSigner(Node rid, List<Node> embedded, Cert issuer, Instant now) {
        if (matchesResponderId(issuer, rid)) return issuer;
        for (Node raw : embedded) {
            Cert cand;
            try {
                cand = Cert.parse(raw.full);
            } catch (VerificationException e) {
                continue;
            }
            if (!matchesResponderId(cand, rid)) continue;
            if (!cand.issuedBy(issuer)) throw fail("OCSP responder certificate is not issued by the TSU issuer");
            if (!cand.validAt(now)) throw fail("OCSP responder certificate expired or not yet valid");
            if (Boolean.FALSE.equals(cand.hasKu(Cert.KU_DIGITAL_SIGNATURE))) throw fail("OCSP responder certificate missing digitalSignature KeyUsage");
            if (cand.eku == null) throw fail("OCSP responder certificate missing ExtendedKeyUsage");
            if (!cand.eku.contains(Oid.EKU_OCSP_SIGNING)) throw fail("OCSP responder certificate missing id-kp-OCSPSigning EKU");
            if (cand.getExt(Oid.OCSP_NO_CHECK) == null) throw fail("OCSP responder certificate missing id-pkix-ocsp-nocheck extension");
            return cand;
        }
        throw fail("No valid OCSP responder certificate matching ResponderID");
    }

    private static RevocationInfo checkOcsp(Cert tsu, Cert issuer, String url, Net net,
                                            List<java.net.InetAddress> pinnedAddresses) throws TransportException {
        byte[] nameHash = HashSpec.sha1(issuer.subject);
        byte[] keyHash = HashSpec.sha1(issuer.spkiBits);
        byte[] certId = Der.seq(Der.seq(Der.encodeOid(Oid.SHA1), new byte[] {0x05, 0x00}),
                Der.tlv(0x04, nameHash), Der.tlv(0x04, keyHash), Der.uint(tsu.serial));
        byte[] req = Der.seq(Der.seq(Der.seq(Der.seq(certId))));
        byte[] body = net.fetch("POST", url, Config.MAX_HTTP_BYTES, req, "application/ocsp-request", pinnedAddresses);

        List<Node> resp;
        try {
            resp = Der.readOne(body, "OCSPResponse").seq("OCSPResponse");
        } catch (VerificationException e) {
            throw fail("Malformed OCSPResponse DER: " + e.getMessage());
        }
        if (resp.isEmpty() || !resp.get(0).isUniv(Node.ENUMERATED)) throw fail("Malformed OCSPResponse DER: missing responseStatus");
        long status = resp.get(0).body.length == 1 ? resp.get(0).body[0] : -1;
        if (status != 0) throw fail("OCSP responder returned non-successful status: " + ocspStatusName(status));
        if (resp.size() < 2 || !resp.get(1).isCtx(0)) throw fail("Malformed OCSPResponse DER: missing responseBytes");
        List<Node> rb = resp.get(1).explicit("responseBytes").seq("ResponseBytes");
        if (rb.size() != 2) throw fail("Malformed OCSPResponse DER: malformed responseBytes");
        String rtype = rb.get(0).oid("responseType");
        if (!rtype.equals(Oid.OCSP_BASIC)) throw fail("Unsupported OCSP responseType " + rtype);
        List<Node> basic;
        try {
            basic = Der.readOne(rb.get(1).octets("response"), "BasicOCSPResponse").seq("BasicOCSPResponse");
        } catch (VerificationException e) {
            throw fail("Malformed BasicOCSPResponse: " + e.getMessage());
        }
        if (basic.size() < 3) throw fail("Malformed BasicOCSPResponse: missing fields");
        Node tbs = basic.get(0);
        String sigAlg = basic.get(1).algOid("BasicOCSPResponse.signatureAlgorithm");
        byte[] sig = basic.get(2).bits("BasicOCSPResponse.signature");
        List<Node> certs = basic.size() > 3 && basic.get(3).isCtx(0) ? basic.get(3).explicit("certs").seq("certs") : List.of();
        List<Node> rd;
        try {
            rd = tbs.seq("ResponseData");
        } catch (VerificationException e) {
            throw fail("Malformed OCSP ResponseData: " + e.getMessage());
        }
        int i = !rd.isEmpty() && rd.get(0).isCtx(0) ? 1 : 0;
        if (rd.size() < i + 3) throw fail("Malformed OCSP ResponseData: missing fields");
        Node rid = rd.get(i);
        Der.parseTime(rd.get(i + 1), "producedAt");
        List<Node> responses = rd.get(i + 2).seq("responses");

        Instant now = Instant.now();
        Cert signer = resolveOcspSigner(rid, certs, issuer, now);
        SigAlg a = Cert.sigBound(sigAlg);
        if (a == null) throw fail("Disallowed OCSP signature hash algorithm: " + sigAlg);
        if (!Cert.verifyRaw(signer.key, a.family(), a.hash(), tbs.full, sig)) throw fail("Cryptographic signature verification failed");
        if (responses.size() != 1) throw fail("OCSP response must contain exactly one SingleResponse, got " + responses.size());
        List<Node> sr = responses.get(0).seq("SingleResponse");
        if (sr.size() < 3) throw fail("Malformed SingleResponse");
        List<Node> cid = sr.get(0).seq("CertID");
        boolean cidOk;
        try {
            cidOk = cid.size() == 4 && cid.get(0).algOid("CertID.hashAlgorithm").equals(Oid.SHA1)
                    && ctEq(cid.get(1).octets("issuerNameHash"), nameHash)
                    && ctEq(cid.get(2).octets("issuerKeyHash"), keyHash)
                    && cid.get(3).bigInt("serialNumber").equals(tsu.serial);
        } catch (VerificationException e) {
            cidOk = false;
        }
        if (!cidOk) throw fail("OCSP response CertID does not match TSU certificate and issuer");
        Node certStatus = sr.get(1);
        Instant thisUpdate = Der.parseTime(sr.get(2), "thisUpdate");
        Instant nextUpdate = null;
        for (Node n : sr.subList(3, sr.size())) {
            if (n.isCtx(0)) nextUpdate = Der.parseTime(n.explicit("nextUpdate"), "nextUpdate");
        }
        if (thisUpdate.isAfter(now.plus(Config.CLOCK_SKEW))) throw fail("OCSP thisUpdate missing or in the future");
        if (nextUpdate == null) throw fail("OCSP response missing mandatory nextUpdate");
        if (now.minus(Config.CLOCK_SKEW).isAfter(nextUpdate)) throw fail("OCSP response expired at " + Der.fmtSeconds(nextUpdate));
        if (certStatus.cls != Node.CONTEXT || certStatus.tag > 2) throw fail("Unrecognized OCSP certStatus");
        if (certStatus.tag == 1) {
            String at = "";
            try {
                at = Der.fmtSeconds(Der.parseTime(certStatus.children("RevokedInfo").get(0), "revocationTime"));
            } catch (VerificationException | IndexOutOfBoundsException ignored) {
                // revocation time is informational
            }
            throw fail("TSU certificate is REVOKED via OCSP (at " + at + ")");
        }
        if (certStatus.tag == 2) throw fail("OCSP responder returned UNKNOWN status for TSU certificate");
        return new RevocationInfo("ocsp", "good", url, Der.fmtSeconds(thisUpdate), Der.fmtSeconds(nextUpdate), false);
    }

    // ── Step 7b: CRL ────────────────────────────────────────────────────────

    private static void checkIdp(byte[] value) {
        for (Node f : Der.readOne(value, "IssuingDistributionPoint").seq("IssuingDistributionPoint")) {
            boolean restricts = switch (f.tag) {
                case 0 -> true;
                case 1 -> false;
                case 2, 4, 5 -> f.body.length > 0 && f.body[0] != 0;
                case 3 -> {
                    boolean any = false;
                    for (int k = 1; k < f.body.length; k++) {
                        if (f.body[k] != 0) any = true;
                    }
                    yield any;
                }
                default -> true;
            };
            if (f.cls != Node.CONTEXT || restricts) {
                throw fail("CRL IssuingDistributionPoint restricts scope (partitioned/indirect/CA-only/reason-subset)");
            }
        }
    }

    private record Revoked(BigInteger serial, Instant at) {}

    private record CrlExt(String oid, byte[] value) {}

    private static RevocationInfo checkCrl(Cert tsu, Cert issuer, byte[] raw, String source, boolean fallback) {
        String malformed = "Malformed CRL (" + source + "): ";
        byte[] der = raw;
        String sigAlg;
        byte[] sig;
        byte[] issuerDer;
        Node tbsNode;
        Instant thisUpdate;
        Instant nextUpdate = null;
        List<Revoked> revoked = new ArrayList<>();
        List<CrlExt> exts = new ArrayList<>();
        try {
            if (Der.contains(raw, "-----BEGIN X509 CRL-----")) {
                List<byte[]> blocks = Der.pemBlocks(raw, "X509 CRL");
                if (blocks.isEmpty()) throw fail(malformed + "no PEM block");
                der = blocks.get(0);
            }
            List<Node> top = Der.readOne(der, "CertificateList").seq("CertificateList");
            if (top.size() != 3) throw fail("unexpected number of fields");
            tbsNode = top.get(0);
            sigAlg = top.get(1).algOid("CertificateList.signatureAlgorithm");
            sig = top.get(2).bits("CertificateList.signature");
            List<Node> tbs = tbsNode.seq("TBSCertList");
            int i = !tbs.isEmpty() && tbs.get(0).isUniv(Node.INTEGER) ? 1 : 0;
            if (tbs.size() < i + 3) throw fail("TBSCertList: missing fields");
            tbs.get(i).algOid("TBSCertList.signature");
            tbs.get(i + 1).seq("TBSCertList.issuer");
            issuerDer = tbs.get(i + 1).full;
            thisUpdate = Der.parseTime(tbs.get(i + 2), "thisUpdate");
            for (Node n : tbs.subList(i + 3, tbs.size())) {
                if (n.isUniv(Node.UTC_TIME) || n.isUniv(Node.GENERALIZED_TIME)) {
                    nextUpdate = Der.parseTime(n, "nextUpdate");
                } else if (n.isUniv(Node.SEQUENCE)) {
                    for (Node rc : n.children("revokedCertificates")) {
                        List<Node> k = rc.seq("RevokedCertificate");
                        if (k.size() < 2) throw fail("RevokedCertificate: malformed");
                        revoked.add(new Revoked(k.get(0).bigInt("userCertificate"), Der.parseTime(k.get(1), "revocationDate")));
                    }
                } else if (n.isCtx(0)) {
                    for (Node e : n.explicit("crlExtensions").seq("Extensions")) {
                        List<Node> f = e.seq("Extension");
                        if (f.size() < 2) throw fail("Extension: malformed");
                        exts.add(new CrlExt(f.get(0).oid("Extension.extnID"), f.get(f.size() - 1).octets("extnValue")));
                    }
                } else {
                    throw fail("TBSCertList: unexpected field");
                }
            }
        } catch (VerificationException e) {
            if (e.getMessage().startsWith("Malformed CRL")) throw e;
            throw fail(malformed + e.getMessage());
        }

        if (!Arrays.equals(issuerDer, issuer.subject)) throw fail("CRL issuer does not match TSU issuer subject");
        if (Boolean.FALSE.equals(issuer.hasKu(Cert.KU_CRL_SIGN))) throw fail("TSU issuer certificate missing cRLSign KeyUsage");
        SigAlg a = Cert.sigBound(sigAlg);
        if (a == null) throw fail("Disallowed CRL signature hash algorithm: " + sigAlg);
        if (!Cert.verifyRaw(issuer.key, a.family(), a.hash(), tbsNode.full, sig)) throw fail("CRL signature is NOT valid under issuer CA");
        for (CrlExt e : exts) {
            if (e.oid().equals(Oid.EXT_DELTA_CRL)) throw fail("Delta CRL is not accepted as a full revocation list");
        }
        for (CrlExt e : exts) {
            if (e.oid().equals(Oid.EXT_IDP)) checkIdp(e.value());
        }
        Instant now = Instant.now();
        if (thisUpdate.isAfter(now.plus(Config.CLOCK_SKEW))) throw fail("CRL thisUpdate is in the future");
        if (nextUpdate == null) throw fail("CRL missing mandatory nextUpdate");
        if (now.minus(Config.CLOCK_SKEW).isAfter(nextUpdate)) throw fail("CRL expired at " + Der.fmtSeconds(nextUpdate));
        for (Revoked r : revoked) {
            if (r.serial().equals(tsu.serial)) throw fail("TSU certificate is REVOKED in CRL (at " + Der.fmtSeconds(r.at()) + ")");
        }
        return new RevocationInfo("crl", "good", source, Der.fmtSeconds(thisUpdate), Der.fmtSeconds(nextUpdate), fallback);
    }

    /** Selected revocation URL with the validated addresses to pin (null for trusted-configuration URLs). */
    private record Target(String url, List<java.net.InetAddress> addresses) {}

    /** override → first certificate-embedded URL (subject to network policy) → default. */
    private static Target selectUrl(Net net, String over, List<String> embedded, String kind, String def, List<String> warnings)
            throws TransportException {
        if (over != null && !over.isEmpty()) return new Target(over, null);
        if (!embedded.isEmpty()) {
            Pins pins = policySkip(net, kind, embedded.get(0), warnings);
            if (!pins.skip()) return new Target(embedded.get(0), pins.addresses());
        }
        return new Target(def, null);
    }

    // ── VERIFY ──────────────────────────────────────────────────────────────

    private static VerifyResult reject(VerifyResult res, int exit, String category, String step, String msg) {
        res.valid = false;
        res.exitCode = exit;
        if (CHECK_STEPS.contains(step)) res.checks.put(step, new CheckResult(false, msg));
        res.error = new ErrorInfo(category, step, msg);
        return res;
    }

    static VerifyResult verify(VerifyOptions o) {
        VerifyResult res = new VerifyResult();
        res.valid = false;
        res.exitCode = 2;
        if (o == null || o.token == null) return reject(res, 1, "usage", "input", "token is required");
        if (inputCount(o.data, o.stream, o.digest) != 1) return reject(res, 1, "usage", "input", "Specify exactly one of data, stream, or digest");
        BigInteger expectedNonce = null;
        if (o.nonce != null) {
            if (!NONCE_RE.matcher(o.nonce).matches()) return reject(res, 1, "usage", "input", "Invalid nonce hex: '" + o.nonce + "'");
            String h = o.nonce.startsWith("0x") || o.nonce.startsWith("0X") ? o.nonce.substring(2) : o.nonce;
            expectedNonce = new BigInteger(h, 16);
        }
        if (o.ocspUrl != null && !Net.isHttpUrl(o.ocspUrl)) return reject(res, 1, "usage", "input", "Invalid ocspUrl: unsupported URL scheme");
        if (o.crlUrl != null && !Net.isHttpUrl(o.crlUrl)) return reject(res, 1, "usage", "input", "Invalid crlUrl: unsupported URL scheme");
        if (o.offline && (o.ca == null || o.offlineCrl == null)) return reject(res, 1, "usage", "input", "Offline mode requires ca and offlineCrl");
        Duration timeout;
        try {
            timeout = normalizeTimeout(o.timeout);
        } catch (IllegalArgumentException e) {
            return reject(res, 1, "usage", "input", e.getMessage());
        }
        String policy = o.policyOid != null ? o.policyOid : Config.DEFAULT_POLICY_OID;
        Net net = new Net(o.allowHttp, o.allowPrivateNetwork, timeout, o.transport);

        Cert root;
        if (o.ca != null) {
            try {
                root = Cert.parseAuto(o.ca);
            } catch (VerificationException e) {
                return reject(res, 1, "usage", "trustAnchor", "Cannot parse Root CA certificate: " + e.getMessage());
            }
        } else {
            byte[] raw;
            try {
                raw = net.get(Config.DEFAULT_CA_URL, Config.MAX_HTTP_BYTES);
            } catch (TransportException e) {
                return reject(res, 1, "transport", "trustAnchor", "Cannot fetch Root CA: " + e.getMessage());
            }
            try {
                root = Cert.parseAuto(raw);
            } catch (VerificationException e) {
                return reject(res, 2, "verification", "trustAnchor", "Cannot parse fetched Root CA certificate: " + e.getMessage());
            }
            String got = Der.hex(HashSpec.SHA256.digest(root.spki));
            if (!ctEq(got.getBytes(StandardCharsets.US_ASCII), Config.DEFAULT_ROOT_SPKI_PIN.getBytes(StandardCharsets.US_ASCII))) {
                return reject(res, 2, "verification", "trustAnchor",
                        "Auto-fetched Root CA SPKI pin mismatch: got=" + got + " expected=" + Config.DEFAULT_ROOT_SPKI_PIN);
            }
        }

        String step = "structure";
        try {
            ParsedToken pt = parseToken(o.token);
            TstInfo tst = pt.tst();
            res.serial = Der.intHex(tst.serial);
            res.genTime = Der.fmtMillis(tst.genTime);
            res.checks.put("structure", new CheckResult(true, "valid CMS SignedData / TSTInfo"));

            step = "cmsSignature";
            Cert signer = findSigner(pt);
            verifyCmsSignature(pt, signer);
            res.checks.put("cmsSignature", new CheckResult(true, "CMS signature & ESSCertIDv2 valid"));

            step = "messageImprint";
            HashSpec h = HashSpec.byOid(tst.imprintAlg);
            if (h == null) throw fail("Unsupported messageImprint hash OID: " + tst.imprintAlg);
            res.hashAlgorithm = h.label;
            res.imprint = Der.hex(tst.hashedMessage);
            byte[] expected;
            try {
                expected = h.hashInput(o.data, o.stream, o.digest);
            } catch (Der.InputReadException e) {
                return reject(res, 1, "io", "messageImprint", e.getMessage());
            }
            String expectedHex = Der.hex(expected);
            if (!ctEq(tst.hashedMessage, expected)) throw fail("messageImprint mismatch: token=" + res.imprint + " input=" + expectedHex);
            res.checks.put("messageImprint", new CheckResult(true, h.label + " matches (" + expectedHex.substring(0, 16) + "...)"));

            step = "policyAndNonce";
            res.policy = tst.policy;
            res.nonce = tst.nonce != null ? Der.intHex(tst.nonce) : null;
            if (!tst.policy.equals(policy)) throw fail("Policy OID mismatch: token=" + tst.policy + " expected=" + policy);
            String nonceNote;
            if (expectedNonce != null) {
                if (tst.nonce == null || !tst.nonce.equals(expectedNonce)) {
                    throw fail("Nonce mismatch: expected=" + Der.magHex(expectedNonce) + " token="
                            + (tst.nonce != null ? Der.intHex(tst.nonce) : "none"));
                }
                String m = Der.magHex(expectedNonce);
                nonceNote = "nonce=" + "0".repeat(Math.max(0, 16 - m.length())) + m;
            } else {
                nonceNote = tst.nonce != null ? "nonce=present (unchecked)" : "nonce=none (unchecked)";
            }
            res.checks.put("policyAndNonce", new CheckResult(true, "policy=" + tst.policy + ", " + nonceNote));

            step = "tsuProfile";
            checkTsuProfile(signer, tst.genTime);
            res.checks.put("tsuProfile", new CheckResult(true, "CA:FALSE, critical-only timeStamping EKU, KeyUsage & validity at " + res.genTime));

            step = "certChain";
            ChainResult chain = verifyChain(signer, pt.certs(), root, tst.genTime, o.offlineCrl == null && !o.offline, net, res.warnings);
            String rootSubject = Der.rfc4514(root.subject);
            res.chainLength = chain.length();
            res.rootSubject = rootSubject;
            res.checks.put("certChain", new CheckResult(true, chain.length() + "-cert chain verified against " + rootSubject));

            step = "revocation";
            RevocationInfo rev;
            if (o.offlineCrl != null) {
                rev = checkCrl(signer, chain.issuer(), o.offlineCrl, "offline-memory", false);
            } else {
                Target target = selectUrl(net, o.ocspUrl, signer.aiaOcsp, "AIA OCSP", Config.DEFAULT_OCSP_URL, res.warnings);
                try {
                    rev = checkOcsp(signer, chain.issuer(), target.url(), net, target.addresses());
                } catch (TransportException te) {
                    Target crlTarget = selectUrl(net, o.crlUrl, signer.crlDps, "CRL distribution point", Config.DEFAULT_CRL_URL, res.warnings);
                    res.warnings.add("OCSP transport unavailable (" + te.getMessage() + "); fell back to CRL " + crlTarget.url());
                    byte[] crl = net.get(crlTarget.url(), Config.MAX_CRL_HTTP_BYTES, crlTarget.addresses());
                    rev = checkCrl(signer, chain.issuer(), crl, crlTarget.url(), true);
                }
            }
            res.revocation = rev;
            String detail = rev.method().equals("ocsp")
                    ? "OCSP good (thisUpdate=" + rev.thisUpdate() + ", nextUpdate=" + rev.nextUpdate() + ")"
                    : "CRL good (" + rev.source() + ", nextUpdate=" + rev.nextUpdate() + ")";
            res.checks.put("revocation", new CheckResult(true, detail));
            res.valid = true;
            res.exitCode = 0;
            res.error = null;
            return res;
        } catch (TransportException e) {
            return reject(res, 1, "transport", step, e.getMessage());
        } catch (VerificationException e) {
            return reject(res, 2, "verification", step, e.getMessage());
        } catch (RuntimeException e) {
            return reject(res, 2, "verification", step, "Internal error: " + e);
        }
    }
}
