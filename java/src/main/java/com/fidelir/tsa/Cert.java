package com.fidelir.tsa;

import com.fidelir.tsa.Der.Node;
import com.fidelir.tsa.Der.VerificationException;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static com.fidelir.tsa.Der.fail;

/** An X.509 certificate with the extensions the verifier needs, decoded once. */
final class Cert {

    static final int KU_DIGITAL_SIGNATURE = 0;
    static final int KU_CONTENT_COMMITMENT = 1;
    static final int KU_KEY_CERT_SIGN = 5;
    static final int KU_CRL_SIGN = 6;

    // ── Public keys and signatures ──────────────────────────────────────────

    /** Public key material; JCA key objects are built per verification (no shared mutable state). */
    record PubKey(String family, String curve, int rsaBits, String description, BigInteger n, BigInteger e, ECPoint point) {}

    record SigAlg(String family, HashSpec hash) {}

    private static final Map<String, ECParameterSpec> CURVES = Map.of(
            Oid.P256, curveSpec("secp256r1"), Oid.P384, curveSpec("secp384r1"), Oid.P521, curveSpec("secp521r1"));

    private static ECParameterSpec curveSpec(String name) {
        try {
            AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
            ap.init(new ECGenParameterSpec(name));
            return ap.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException(ex);
        }
    }

    /** (key family, bound hash or null) of an allowed signature algorithm OID, or null. */
    static SigAlg sigByOid(String oid) {
        return switch (oid) {
            case Oid.RSA_ENCRYPTION -> new SigAlg("rsa", null);
            case Oid.RSA_SHA256 -> new SigAlg("rsa", HashSpec.SHA256);
            case Oid.RSA_SHA384 -> new SigAlg("rsa", HashSpec.SHA384);
            case Oid.RSA_SHA512 -> new SigAlg("rsa", HashSpec.SHA512);
            case Oid.ECDSA_SHA256 -> new SigAlg("ec", HashSpec.SHA256);
            case Oid.ECDSA_SHA384 -> new SigAlg("ec", HashSpec.SHA384);
            case Oid.ECDSA_SHA512 -> new SigAlg("ec", HashSpec.SHA512);
            default -> null;
        };
    }

    /** Hash-bound SHA-256/384/512 RSA or ECDSA signature algorithm, or null. */
    static SigAlg sigBound(String oid) {
        SigAlg a = sigByOid(oid);
        return a != null && a.hash() != null ? a : null;
    }

    static boolean verifyRaw(PubKey key, String family, HashSpec h, byte[] data, byte[] sig) {
        if (!family.equals(key.family())) return false;
        String hashName = h.id.toUpperCase(Locale.ROOT);
        try {
            PublicKey pk;
            Signature s;
            if (family.equals("rsa")) {
                pk = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(key.n(), key.e()));
                s = Signature.getInstance(hashName + "withRSA");
            } else {
                ECParameterSpec spec = CURVES.get(key.curve());
                if (spec == null || key.point() == null) return false;
                pk = KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(key.point(), spec));
                s = Signature.getInstance(hashName + "withECDSA");
            }
            s.initVerify(pk);
            s.update(data);
            return s.verify(sig);
        } catch (GeneralSecurityException | RuntimeException ex) {
            return false;
        }
    }

    /** SEC 1 point (uncompressed or compressed) validated on the curve, or null. */
    private static ECPoint decodePoint(ECParameterSpec spec, byte[] enc) {
        BigInteger p = ((ECFieldFp) spec.getCurve().getField()).getP();
        int fl = (p.bitLength() + 7) / 8;
        if (enc.length == 0) return null;
        BigInteger x;
        BigInteger y;
        BigInteger a = spec.getCurve().getA();
        BigInteger b = spec.getCurve().getB();
        if (enc[0] == 0x04 && enc.length == 1 + 2 * fl) {
            x = new BigInteger(1, Arrays.copyOfRange(enc, 1, 1 + fl));
            y = new BigInteger(1, Arrays.copyOfRange(enc, 1 + fl, enc.length));
            if (x.compareTo(p) >= 0 || y.compareTo(p) >= 0) return null;
            BigInteger rhs = x.pow(3).add(a.multiply(x)).add(b).mod(p);
            if (!y.multiply(y).mod(p).equals(rhs)) return null;
        } else if ((enc[0] == 0x02 || enc[0] == 0x03) && enc.length == 1 + fl) {
            x = new BigInteger(1, Arrays.copyOfRange(enc, 1, enc.length));
            if (x.compareTo(p) >= 0) return null;
            BigInteger rhs = x.pow(3).add(a.multiply(x)).add(b).mod(p);
            y = rhs.modPow(p.add(BigInteger.ONE).shiftRight(2), p);
            if (!y.multiply(y).mod(p).equals(rhs)) return null;
            if (y.testBit(0) != (enc[0] == 0x03)) y = p.subtract(y).mod(p);
        } else {
            return null;
        }
        return new ECPoint(x, y);
    }

    private static PubKey parseKey(List<Node> alg, byte[] bits) {
        String oid = alg.get(0).oid("SubjectPublicKeyInfo.algorithm");
        if (oid.equals(Oid.RSA_ENCRYPTION)) {
            List<Node> k = Der.readOne(bits, "RSAPublicKey").seq("RSAPublicKey");
            if (k.size() != 2) throw fail("RSAPublicKey: malformed");
            BigInteger n = k.get(0).bigInt("RSAPublicKey.modulus");
            BigInteger e = k.get(1).bigInt("RSAPublicKey.publicExponent");
            return new PubKey("rsa", null, n.signum() > 0 ? n.bitLength() : 0, "RSA", n, e, null);
        }
        if (oid.equals(Oid.EC_PUBLIC_KEY)) {
            String curve = alg.size() > 1 ? alg.get(1).oid("ECParameters") : "";
            ECParameterSpec spec = CURVES.get(curve);
            ECPoint point = null;
            if (spec != null) {
                point = decodePoint(spec, bits);
                if (point == null) throw fail("invalid EC public key for curve " + curve);
            }
            return new PubKey("ec", curve, 0, curve, null, null, point);
        }
        return new PubKey(null, null, 0, oid, null, null, null);
    }

    // ── Certificate ─────────────────────────────────────────────────────────

    record Ext(String oid, boolean critical, byte[] value) {}

    byte[] raw;
    byte[] tbs;
    BigInteger serial;
    String sigAlg;
    byte[] signature;
    byte[] issuer;
    byte[] subject;
    byte[] spki;
    byte[] spkiBits;
    PubKey key;
    Instant notBefore;
    Instant notAfter;
    final List<Ext> exts = new ArrayList<>();
    /** null when BasicConstraints is absent. */
    Boolean bcCa;
    Long bcPathLen;
    byte[] keyUsage;
    List<String> eku;
    byte[] ski;
    final List<String> aiaOcsp = new ArrayList<>();
    final List<String> aiaCaIssuers = new ArrayList<>();
    final List<String> crlDps = new ArrayList<>();

    private Cert() {}

    private static List<String> uris(List<Node> names) {
        List<String> out = new ArrayList<>();
        for (Node g : names) {
            if (g.isCtx(6) && !g.constructed) out.add(new String(g.body, StandardCharsets.ISO_8859_1));
        }
        return out;
    }

    static Cert parse(byte[] der) {
        List<Node> top = Der.readOne(der, "Certificate").seq("Certificate");
        if (top.size() != 3) throw fail("Certificate: malformed");
        List<Node> tbs = top.get(0).seq("TBSCertificate");
        int i = !tbs.isEmpty() && tbs.get(0).isCtx(0) ? 1 : 0;
        if (tbs.size() < i + 6) throw fail("TBSCertificate: missing fields");
        List<Node> validity = tbs.get(i + 3).seq("Validity");
        if (validity.size() != 2) throw fail("Validity: malformed");
        tbs.get(i + 2).seq("issuer");
        tbs.get(i + 4).seq("subject");
        List<Node> spki = tbs.get(i + 5).seq("SubjectPublicKeyInfo");
        if (spki.size() != 2) throw fail("SubjectPublicKeyInfo: malformed");
        List<Node> alg = spki.get(0).seq("SubjectPublicKeyInfo.algorithm");
        if (alg.isEmpty()) throw fail("SubjectPublicKeyInfo.algorithm: malformed");
        Cert c = new Cert();
        c.raw = der.clone();
        c.tbs = top.get(0).full;
        c.serial = tbs.get(i).bigInt("serialNumber");
        c.sigAlg = top.get(1).algOid("Certificate.signatureAlgorithm");
        c.signature = top.get(2).bits("Certificate.signature");
        c.issuer = tbs.get(i + 2).full;
        c.subject = tbs.get(i + 4).full;
        c.spki = tbs.get(i + 5).full;
        c.spkiBits = spki.get(1).bits("subjectPublicKey");
        c.key = parseKey(alg, c.spkiBits);
        c.notBefore = Der.parseTime(validity.get(0), "notBefore");
        c.notAfter = Der.parseTime(validity.get(1), "notAfter");
        for (Node n : tbs.subList(i + 6, tbs.size())) {
            if (n.isCtx(3)) {
                for (Node e : n.explicit("extensions").seq("Extensions")) {
                    List<Node> f = e.seq("Extension");
                    if (f.size() < 2 || f.size() > 3) throw fail("Extension: malformed");
                    String oid = f.get(0).oid("Extension.extnID");
                    boolean critical = f.size() == 3 && f.get(1).bool("Extension.critical");
                    byte[] value = f.get(f.size() - 1).octets("Extension.extnValue");
                    if (c.getExt(oid) != null) throw fail("certificate contains duplicate extension " + oid);
                    c.exts.add(new Ext(oid, critical, value));
                }
            } else if (!n.isCtx(1) && !n.isCtx(2)) {
                throw fail("TBSCertificate: unexpected field");
            }
        }
        c.decodeExtensions();
        return c;
    }

    private void decodeExtensions() {
        for (Ext e : exts) {
            Node v = Der.readOne(e.value(), e.oid());
            switch (e.oid()) {
                case Oid.EXT_BASIC_CONSTRAINTS -> {
                    boolean ca = false;
                    Long path = null;
                    for (Node n : v.seq("BasicConstraints")) {
                        if (n.isUniv(Node.BOOLEAN)) {
                            ca = n.bool("BasicConstraints.cA");
                        } else if (n.isUniv(Node.INTEGER)) {
                            BigInteger p = new BigInteger(n.body);
                            if (p.signum() < 0 || p.bitLength() > 32) throw fail("BasicConstraints: invalid pathLenConstraint");
                            path = p.longValue();
                        } else {
                            throw fail("BasicConstraints: malformed");
                        }
                    }
                    bcCa = ca;
                    bcPathLen = path;
                }
                case Oid.EXT_KEY_USAGE -> {
                    if (!v.isUniv(Node.BIT_STRING) || v.constructed || v.body.length == 0) throw fail("KeyUsage: malformed");
                    keyUsage = Arrays.copyOfRange(v.body, 1, v.body.length);
                }
                case Oid.EXT_EKU -> {
                    List<String> list = new ArrayList<>();
                    for (Node n : v.seq("ExtendedKeyUsage")) list.add(n.oid("KeyPurposeId"));
                    eku = list;
                }
                case Oid.EXT_SKI -> ski = v.octets("SubjectKeyIdentifier");
                case Oid.EXT_AIA -> {
                    for (Node ad : v.seq("AuthorityInfoAccess")) {
                        List<Node> k = ad.seq("AccessDescription");
                        if (k.size() != 2) throw fail("AccessDescription: malformed");
                        String method = k.get(0).oid("accessMethod");
                        if (method.equals(Oid.AD_OCSP)) aiaOcsp.addAll(uris(k.subList(1, 2)));
                        else if (method.equals(Oid.AD_CA_ISSUERS)) aiaCaIssuers.addAll(uris(k.subList(1, 2)));
                    }
                }
                case Oid.EXT_CDP -> {
                    for (Node dp : v.seq("CRLDistributionPoints")) {
                        for (Node f : dp.seq("DistributionPoint")) {
                            if (!f.isCtx(0)) continue;
                            for (Node name : f.children("distributionPoint")) {
                                if (name.isCtx(0)) crlDps.addAll(uris(name.children("fullName")));
                            }
                        }
                    }
                }
                default -> { }
            }
        }
    }

    Ext getExt(String oid) {
        for (Ext e : exts) {
            if (e.oid().equals(oid)) return e;
        }
        return null;
    }

    /** null when KeyUsage is absent. */
    Boolean hasKu(int bit) {
        return keyUsage == null ? null : Der.bitAt(keyUsage, bit);
    }

    boolean isCa() {
        return Boolean.TRUE.equals(bcCa);
    }

    boolean validAt(Instant t) {
        return !t.isBefore(notBefore) && !t.isAfter(notAfter);
    }

    /** Byte-exact name match plus a SHA-256/384/512 RSA/ECDSA signature by the parent key. */
    boolean issuedBy(Cert parent) {
        if (!Arrays.equals(issuer, parent.subject)) return false;
        SigAlg a = sigBound(sigAlg);
        return a != null && verifyRaw(parent.key, a.family(), a.hash(), tbs, signature);
    }

    /** DER certificate, or the first CERTIFICATE block of a PEM document. */
    static Cert parseAuto(byte[] raw) {
        if (Der.contains(raw, "-----BEGIN")) {
            List<byte[]> blocks = Der.pemBlocks(raw, "CERTIFICATE");
            if (blocks.isEmpty()) throw fail("no CERTIFICATE PEM block");
            return parse(blocks.get(0));
        }
        return parse(raw);
    }

    /** AIA caIssuers payload: PEM bundle, DER certificate, or PKCS#7 certs-only SignedData. */
    static List<Cert> parseBundle(byte[] raw) {
        List<Cert> out = new ArrayList<>();
        if (Der.contains(raw, "-----BEGIN CERTIFICATE-----")) {
            for (byte[] b : Der.pemBlocks(raw, "CERTIFICATE")) out.add(parse(b));
            return out;
        }
        try {
            out.add(parse(raw));
            return out;
        } catch (VerificationException certErr) {
            Cms.SignedData sd;
            try {
                sd = Cms.SignedData.parse(raw);
            } catch (VerificationException ignored) {
                throw certErr;
            }
            for (byte[] b : sd.certificates) out.add(parse(b));
            return out;
        }
    }
}
