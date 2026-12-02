package com.fidelir.tsa;

import com.fidelir.tsa.Der.Node;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static com.fidelir.tsa.Der.fail;

/** RFC 3161 / RFC 5652 structures. */
final class Cms {

    private Cms() {}

    static final class TimeStampResp {
        private static final int[] FAIL_BITS = {0, 2, 5, 14, 15, 16, 17, 25};
        private static final String[] FAIL_NAMES = {
            "badAlg", "badRequest", "badDataFormat", "timeNotAvailable", "unacceptedPolicy",
            "unacceptedExtension", "addInfoNotAvailable", "systemFailure",
        };

        long status;
        final List<String> statusText = new ArrayList<>();
        final List<String> failInfo = new ArrayList<>();
        byte[] token;

        static String statusName(long s) {
            return switch ((int) Math.max(-1, Math.min(s, 6))) {
                case 0 -> "granted";
                case 1 -> "grantedWithMods";
                case 2 -> "rejection";
                case 3 -> "waiting";
                case 4 -> "revocationWarning";
                case 5 -> "revocationNotification";
                default -> "status(" + s + ")";
            };
        }

        static TimeStampResp parse(byte[] b) {
            List<Node> kids = Der.readOne(b, "TimeStampResp").seq("TimeStampResp");
            if (kids.isEmpty() || kids.size() > 2) throw fail("TimeStampResp: unexpected number of fields");
            List<Node> si = kids.get(0).seq("PKIStatusInfo");
            if (si.isEmpty()) throw fail("PKIStatusInfo: malformed");
            TimeStampResp r = new TimeStampResp();
            r.status = Der.toLong(si.get(0).integer("PKIStatusInfo.status"));
            for (Node n : si.subList(1, si.size())) {
                if (n.isUniv(Node.SEQUENCE)) {
                    for (Node s : n.children("PKIFreeText")) r.statusText.add(new String(s.body, StandardCharsets.UTF_8));
                } else if (n.isUniv(Node.BIT_STRING) && !n.constructed && n.body.length > 0) {
                    byte[] payload = java.util.Arrays.copyOfRange(n.body, 1, n.body.length);
                    for (int i = 0; i < FAIL_BITS.length; i++) {
                        if (Der.bitAt(payload, FAIL_BITS[i])) r.failInfo.add(FAIL_NAMES[i]);
                    }
                } else {
                    throw fail("PKIStatusInfo: unexpected field");
                }
            }
            if (kids.size() == 2) {
                if (!kids.get(1).isUniv(Node.SEQUENCE)) throw fail("timeStampToken: unexpected ASN.1 element");
                r.token = kids.get(1).full;
            }
            return r;
        }
    }

    record CmsAttr(String type, List<Node> values) {}

    static final class SignerInfo {
        byte[] sidIssuer;
        BigInteger sidSerial;
        byte[] sidSki;
        String digestAlg;
        /** signedAttrs re-tagged as SET (0x31), otherwise the exact received bytes. */
        byte[] signedAttrs;
        final List<CmsAttr> attrs = new ArrayList<>();
        String sigAlg;
        byte[] signature;

        static SignerInfo parse(Node v) {
            List<Node> kids = v.seq("SignerInfo");
            int[] i = {0};
            java.util.function.Function<String, Node> next = err -> {
                if (i[0] >= kids.size()) throw fail(err);
                return kids.get(i[0]++);
            };
            SignerInfo si = new SignerInfo();
            next.apply("SignerInfo: missing fields").integer("SignerInfo.version");
            Node sid = next.apply("SignerInfo: missing fields");
            if (sid.isUniv(Node.SEQUENCE) && sid.constructed) {
                List<Node> s = sid.children("IssuerAndSerialNumber");
                if (s.size() != 2 || !s.get(0).isUniv(Node.SEQUENCE)) throw fail("IssuerAndSerialNumber: malformed");
                si.sidIssuer = s.get(0).full;
                si.sidSerial = s.get(1).bigInt("IssuerAndSerialNumber.serialNumber");
            } else if (sid.isCtx(0) && !sid.constructed) {
                si.sidSki = sid.body;
            } else {
                throw fail("Unsupported SignerIdentifier type");
            }
            si.digestAlg = next.apply("SignerInfo: missing fields").algOid("SignerInfo.digestAlgorithm");
            if (i[0] < kids.size() && kids.get(i[0]).isCtx(0)) {
                Node sa = kids.get(i[0]++);
                if (!sa.constructed) throw fail("SignerInfo.signedAttrs: expected constructed [0]");
                byte[] set = sa.full.clone();
                set[0] = 0x31;
                si.signedAttrs = set;
                for (Node a : sa.children("signedAttrs")) {
                    List<Node> ak = a.seq("Attribute");
                    if (ak.size() != 2) throw fail("Attribute: malformed");
                    si.attrs.add(new CmsAttr(ak.get(0).oid("Attribute.type"), ak.get(1).set("Attribute.values")));
                }
            }
            si.sigAlg = next.apply("SignerInfo: missing signatureAlgorithm").algOid("SignerInfo.signatureAlgorithm");
            si.signature = next.apply("SignerInfo: missing signature").octets("SignerInfo.signature");
            if (i[0] < kids.size() && kids.get(i[0]).isCtx(1)) i[0]++;
            if (i[0] != kids.size()) throw fail("SignerInfo: unexpected trailing fields");
            return si;
        }
    }

    static final class SignedData {
        String eContentType;
        byte[] eContent;
        final List<byte[]> certificates = new ArrayList<>();
        List<Node> signerInfos = new ArrayList<>();

        static SignedData parse(byte[] der) {
            List<Node> ck = Der.readOne(der, "ContentInfo").seq("ContentInfo");
            if (ck.size() != 2) throw fail("ContentInfo: unexpected number of fields");
            String ct = ck.get(0).oid("ContentInfo.contentType");
            if (!ct.equals(Oid.SIGNED_DATA)) throw fail("Token content is not CMS SignedData (" + ct + ")");
            if (!ck.get(1).isCtx(0) || !ck.get(1).constructed) throw fail("ContentInfo.content: expected [0]");
            List<Node> wrapped = ck.get(1).children("ContentInfo.content");
            if (wrapped.size() != 1) throw fail("ContentInfo.content: malformed");
            List<Node> kids = wrapped.get(0).seq("SignedData");
            if (kids.size() < 4) throw fail("SignedData: missing fields");
            kids.get(0).integer("SignedData.version");
            kids.get(1).set("SignedData.digestAlgorithms");
            List<Node> encap = kids.get(2).seq("EncapsulatedContentInfo");
            if (encap.isEmpty() || encap.size() > 2) throw fail("EncapsulatedContentInfo: malformed");
            SignedData sd = new SignedData();
            sd.eContentType = encap.get(0).oid("eContentType");
            if (encap.size() == 2) {
                if (!encap.get(1).isCtx(0) || !encap.get(1).constructed) throw fail("eContent: expected [0]");
                List<Node> inner = encap.get(1).children("eContent");
                if (inner.size() != 1) throw fail("eContent: malformed");
                sd.eContent = inner.get(0).octets("eContent");
            }
            int i = 3;
            if (i < kids.size() && kids.get(i).isCtx(0)) {
                if (!kids.get(i).constructed) throw fail("SignedData.certificates: expected constructed [0]");
                for (Node c : kids.get(i).children("SignedData.certificates")) {
                    if (c.isUniv(Node.SEQUENCE) && c.constructed) sd.certificates.add(c.full);
                }
                i++;
            }
            if (i < kids.size() && kids.get(i).isCtx(1)) i++;
            if (i != kids.size() - 1) throw fail("SignedData: unexpected trailing fields");
            sd.signerInfos = kids.get(i).set("SignedData.signerInfos");
            return sd;
        }
    }

    record Accuracy(long seconds, long millis, long micros) {
        static String format(Accuracy a) {
            if (a == null) return "unspecified";
            List<String> parts = new ArrayList<>();
            if (a.seconds > 0) parts.add(a.seconds + "s");
            if (a.millis > 0) parts.add(a.millis + "ms");
            if (a.micros > 0) parts.add(a.micros + "us");
            return parts.isEmpty() ? "unspecified" : String.join(" ", parts);
        }
    }

    static final class TstInfo {
        long version;
        String policy;
        String imprintAlg;
        byte[] hashedMessage;
        BigInteger serial;
        Instant genTime;
        Accuracy accuracy;
        BigInteger nonce;

        static TstInfo parse(byte[] der) {
            List<Node> kids = Der.readOne(der, "TSTInfo").seq("TSTInfo");
            if (kids.size() < 5) throw fail("TSTInfo: missing mandatory fields");
            List<Node> mi = kids.get(2).seq("TSTInfo.messageImprint");
            if (mi.size() != 2) throw fail("TSTInfo.messageImprint: malformed");
            TstInfo t = new TstInfo();
            t.version = Der.toLong(kids.get(0).integer("TSTInfo.version"));
            t.policy = kids.get(1).oid("TSTInfo.policy");
            t.imprintAlg = mi.get(0).algOid("messageImprint.hashAlgorithm");
            t.hashedMessage = mi.get(1).octets("messageImprint.hashedMessage");
            t.serial = kids.get(3).bigInt("TSTInfo.serialNumber");
            t.genTime = Der.parseGenTime(kids.get(4));
            int stage = 0;
            for (Node n : kids.subList(5, kids.size())) {
                int s;
                if (n.isUniv(Node.SEQUENCE) && n.constructed) {
                    s = 1;
                    long sec = 0;
                    long ms = 0;
                    long us = 0;
                    for (Node p : n.children("TSTInfo.accuracy")) {
                        if (p.body.length == 0) throw fail("accuracy: empty INTEGER");
                        long x = Der.toLong(p.body);
                        if (p.isUniv(Node.INTEGER)) sec = x;
                        else if (p.isCtx(0) && !p.constructed) ms = x;
                        else if (p.isCtx(1) && !p.constructed) us = x;
                        else throw fail("TSTInfo.accuracy: unexpected field");
                    }
                    t.accuracy = new Accuracy(sec, ms, us);
                } else if (n.isUniv(Node.BOOLEAN)) {
                    s = 2;
                } else if (n.isUniv(Node.INTEGER)) {
                    s = 3;
                    t.nonce = n.bigInt("TSTInfo.nonce");
                } else if (n.isCtx(0)) {
                    s = 4;
                } else if (n.isCtx(1)) {
                    s = 5;
                } else {
                    throw fail("TSTInfo: unexpected optional field");
                }
                if (s <= stage) throw fail("TSTInfo: duplicated or out-of-order optional field");
                stage = s;
            }
            return t;
        }
    }
}
