package com.fidelir.tsa;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/** Strict DER validation, a minimal DER reader/writer, times, PEM and RFC 4514 names. */
final class Der {

    private Der() {}

    /** A cryptographic / structural / policy failure. */
    static final class VerificationException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        VerificationException(String message) {
            super(message);
        }
    }

    /** A failure reading the caller's input stream. */
    static final class InputReadException extends Exception {
        private static final long serialVersionUID = 1L;

        InputReadException(String message) {
            super(message);
        }
    }

    static VerificationException fail(String message) {
        return new VerificationException(message);
    }

    static final HexFormat HEX = HexFormat.of();

    static String hex(byte[] b) {
        return HEX.formatHex(b);
    }

    /** One DER element: full encoding, content octets, class, constructed bit and tag number. */
    static final class Node {
        static final int UNIVERSAL = 0;
        static final int CONTEXT = 2;
        static final int BOOLEAN = 1, INTEGER = 2, BIT_STRING = 3, OCTET_STRING = 4, OID = 6, ENUMERATED = 10;
        static final int UTC_TIME = 23, GENERALIZED_TIME = 24, SEQUENCE = 16, SET = 17;

        final byte[] full;
        final byte[] body;
        final int cls;
        final boolean constructed;
        final int tag;

        Node(byte[] full, byte[] body, int cls, boolean constructed, int tag) {
            this.full = full;
            this.body = body;
            this.cls = cls;
            this.constructed = constructed;
            this.tag = tag;
        }

        boolean isUniv(int t) {
            return cls == UNIVERSAL && tag == t;
        }

        boolean isCtx(int t) {
            return cls == CONTEXT && tag == t;
        }

        List<Node> children(String what) {
            if (!constructed) throw fail(what + ": expected a constructed element");
            List<Node> out = new ArrayList<>();
            int p = 0;
            while (p < body.length) {
                int[] next = new int[1];
                out.add(readTlv(body, p, what, next));
                p = next[0];
            }
            return out;
        }

        List<Node> seq(String what) {
            if (!isUniv(SEQUENCE) || !constructed) throw fail(what + ": unexpected ASN.1 element");
            return children(what);
        }

        List<Node> set(String what) {
            if (!isUniv(SET) || !constructed) throw fail(what + ": unexpected ASN.1 element");
            return children(what);
        }

        String oid(String what) {
            if (!isUniv(OID) || constructed) throw fail(what + ": expected OBJECT IDENTIFIER");
            String s = decodeOid(body);
            if (s == null) throw fail(what + ": invalid OBJECT IDENTIFIER");
            return s;
        }

        byte[] integer(String what) {
            if (!isUniv(INTEGER) || constructed || body.length == 0) throw fail(what + ": expected INTEGER");
            return body;
        }

        BigInteger bigInt(String what) {
            return new BigInteger(integer(what));
        }

        byte[] octets(String what) {
            if (!isUniv(OCTET_STRING) || constructed) throw fail(what + ": expected OCTET STRING");
            return body;
        }

        byte[] bits(String what) {
            if (!isUniv(BIT_STRING) || constructed || body.length == 0 || body[0] != 0) throw fail(what + ": expected BIT STRING");
            return Arrays.copyOfRange(body, 1, body.length);
        }

        boolean bool(String what) {
            if (constructed || body.length != 1) throw fail(what + ": expected BOOLEAN");
            return body[0] != 0;
        }

        String algOid(String what) {
            List<Node> kids = seq(what);
            if (kids.isEmpty() || kids.size() > 2) throw fail(what + ": malformed AlgorithmIdentifier");
            return kids.get(0).oid(what);
        }

        Node explicit(String what) {
            List<Node> kids = children(what);
            if (kids.size() != 1) throw fail(what + ": malformed explicit tag");
            return kids.get(0);
        }
    }

    // ── Strict DER (docs/sdk-contract.md §6) ────────────────────────────────

    private static final boolean[] UNIVERSAL_PRIMITIVE = new boolean[31];

    static {
        for (int t : new int[] {1, 2, 3, 4, 5, 6, 9, 10, 12, 13, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30}) {
            UNIVERSAL_PRIMITIVE[t] = true;
        }
    }

    private static VerificationException derFail(String reason, int off) {
        return new VerificationException("Non-DER encoding: " + reason + " at offset " + off);
    }

    private static int u8(byte[] b, int i) {
        return b[i] & 0xff;
    }

    /** End offset of an element already validated by walk(). */
    private static int elementEnd(byte[] b, int off) {
        int p = off + 1;
        if ((u8(b, off) & 0x1f) == 0x1f) {
            while ((u8(b, p) & 0x80) != 0) p++;
            p++;
        }
        int l = u8(b, p++);
        if ((l & 0x80) != 0) {
            int n = l & 0x7f;
            l = 0;
            for (int i = 0; i < n; i++) l = (l << 8) | u8(b, p + i);
            p += n;
        }
        return p + l;
    }

    private static void walk(byte[] b, int off, int end, int depth) {
        while (off < end) {
            int start = off;
            int tag = u8(b, off++);
            if ((tag & 0x1f) == 0x1f) {
                boolean first = true;
                long num = 0;
                while (true) {
                    if (off >= end) throw derFail("truncated", start);
                    int c = u8(b, off++);
                    if (first && c == 0x80) throw derFail("non-minimal tag", start);
                    first = false;
                    num = (num << 7) | (c & 0x7f);
                    if (num > 1L << 28) throw derFail("truncated", start);
                    if ((c & 0x80) == 0) break;
                }
                if (num < 31) throw derFail("non-minimal tag", start);
            }
            if (off >= end) throw derFail("truncated", start);
            long l = u8(b, off++);
            if (l == 0x80) throw derFail("indefinite length", start);
            if ((l & 0x80) != 0) {
                int n = (int) (l & 0x7f);
                if (n > 4 || off + n > end) throw derFail("truncated", start);
                if (b[off] == 0) throw derFail("non-minimal length", start);
                l = 0;
                for (int i = 0; i < n; i++) l = (l << 8) | u8(b, off + i);
                off += n;
                if (l < 0x80) throw derFail("non-minimal length", start);
            }
            if (l > end - off) throw derFail("truncated", start);
            int len = (int) l;
            boolean constructed = (tag & 0x20) != 0;
            boolean universal = (tag & 0xc0) == 0;
            int number = tag & 0x1f;
            if (universal && constructed && number < 31 && UNIVERSAL_PRIMITIVE[number]) throw derFail("constructed primitive type", start);
            if (universal && !constructed) {
                if (number == 1 && (len != 1 || (b[off] != 0x00 && b[off] != (byte) 0xff))) throw derFail("invalid BOOLEAN", start);
                if (number == 2 || number == 10) {
                    if (len == 0) throw derFail("invalid INTEGER", start);
                    if (len > 1 && ((b[off] == 0x00 && u8(b, off + 1) < 0x80) || (b[off] == (byte) 0xff && u8(b, off + 1) >= 0x80))) {
                        throw derFail("non-minimal INTEGER", start);
                    }
                }
            }
            if (constructed) {
                if (depth + 1 > Config.MAX_DER_DEPTH) throw derFail("nesting too deep", start);
                walk(b, off, off + len, depth + 1);
                if (tag == 0x31) {
                    int prevStart = -1;
                    int prevEnd = -1;
                    for (int p = off; p < off + len; ) {
                        int nxt = elementEnd(b, p);
                        if (prevStart >= 0 && Arrays.compareUnsigned(b, prevStart, prevEnd, b, p, nxt) > 0) {
                            throw derFail("SET OF not sorted", start);
                        }
                        prevStart = p;
                        prevEnd = nxt;
                        p = nxt;
                    }
                }
            }
            off += len;
        }
    }

    static void assertStrict(byte[] b) {
        if (b.length == 0) throw derFail("truncated", 0);
        walk(b, 0, b.length, 0);
        int end = elementEnd(b, 0);
        if (end != b.length) throw derFail("trailing bytes", end);
    }

    // ── Reader ──────────────────────────────────────────────────────────────

    static Node readTlv(byte[] b, int start, String what, int[] next) {
        int p = start;
        if (p >= b.length) throw fail(what + ": malformed DER");
        int first = u8(b, p++);
        int tag = first & 0x1f;
        if (tag == 0x1f) {
            tag = 0;
            while (true) {
                if (p >= b.length || tag > 1 << 24) throw fail(what + ": malformed DER");
                int c = u8(b, p++);
                tag = (tag << 7) | (c & 0x7f);
                if ((c & 0x80) == 0) break;
            }
        }
        if (p >= b.length) throw fail(what + ": malformed DER");
        long len = u8(b, p++);
        if ((len & 0x80) != 0) {
            int n = (int) (len & 0x7f);
            if (n == 0 || n > 4 || p + n > b.length) throw fail(what + ": malformed DER");
            len = 0;
            for (int i = 0; i < n; i++) len = (len << 8) | u8(b, p + i);
            p += n;
        }
        if (len > b.length - p) throw fail(what + ": malformed DER");
        int end = p + (int) len;
        next[0] = end;
        return new Node(Arrays.copyOfRange(b, start, end), Arrays.copyOfRange(b, p, end), first >> 6, (first & 0x20) != 0, tag);
    }

    static Node readOne(byte[] b, String what) {
        int[] end = new int[1];
        Node n = readTlv(b, 0, what, end);
        if (end[0] != b.length) throw fail(what + ": trailing data after DER element");
        return n;
    }

    static boolean bitAt(byte[] payload, int i) {
        return i / 8 < payload.length && (payload[i / 8] & (0x80 >> (i % 8))) != 0;
    }

    static String decodeOid(byte[] b) {
        if (b.length == 0 || (b[b.length - 1] & 0x80) != 0) return null;
        List<BigInteger> arcs = new ArrayList<>();
        BigInteger v = BigInteger.ZERO;
        boolean started = false;
        for (byte x : b) {
            int c = x & 0xff;
            if (!started && c == 0x80) return null;
            started = true;
            v = v.shiftLeft(7).or(BigInteger.valueOf(c & 0x7f));
            if ((c & 0x80) == 0) {
                arcs.add(v);
                v = BigInteger.ZERO;
                started = false;
            }
        }
        BigInteger f = arcs.get(0);
        StringBuilder sb = new StringBuilder();
        if (f.compareTo(BigInteger.valueOf(40)) < 0) sb.append("0.").append(f);
        else if (f.compareTo(BigInteger.valueOf(80)) < 0) sb.append("1.").append(f.subtract(BigInteger.valueOf(40)));
        else sb.append("2.").append(f.subtract(BigInteger.valueOf(80)));
        for (int i = 1; i < arcs.size(); i++) sb.append('.').append(arcs.get(i));
        return sb.toString();
    }

    // ── Integers ────────────────────────────────────────────────────────────

    static String magHex(BigInteger abs) {
        return abs.abs().toString(16);
    }

    /** Lower-case hex of an INTEGER, "-" prefixed when negative. */
    static String intHex(BigInteger v) {
        return v.signum() < 0 ? "-" + v.negate().toString(16) : v.toString(16);
    }

    static long toLong(byte[] twosComplement) {
        BigInteger v = new BigInteger(twosComplement);
        if (v.bitLength() > 63) return v.signum() < 0 ? Long.MIN_VALUE : Long.MAX_VALUE;
        return v.longValue();
    }

    // ── Writer ──────────────────────────────────────────────────────────────

    static byte[] tlv(int tag, byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        ByteArrayOutputStream out = new ByteArrayOutputStream(n + 6);
        out.write(tag);
        if (n < 0x80) {
            out.write(n);
        } else {
            int count = 0;
            for (int x = n; x > 0; x >>>= 8) count++;
            out.write(0x80 | count);
            for (int i = count - 1; i >= 0; i--) out.write(n >>> (8 * i));
        }
        for (byte[] p : parts) out.write(p, 0, p.length);
        return out.toByteArray();
    }

    static byte[] seq(byte[]... parts) {
        return tlv(0x30, parts);
    }

    static byte[] uint(BigInteger v) {
        return tlv(0x02, v.toByteArray());
    }

    /** DER OBJECT IDENTIFIER from dotted notation, validating the arcs. */
    static byte[] encodeOid(String dotted) {
        String[] parts = dotted.split("\\.", -1);
        if (parts.length < 2) throw new IllegalArgumentException("too few arcs");
        List<BigInteger> arcs = new ArrayList<>();
        for (String p : parts) {
            boolean digits = !p.isEmpty();
            for (int i = 0; i < p.length(); i++) {
                if (p.charAt(i) < '0' || p.charAt(i) > '9') digits = false;
            }
            if (!digits || (p.length() > 1 && p.charAt(0) == '0')) throw new IllegalArgumentException("invalid arc '" + p + "'");
            arcs.add(new BigInteger(p));
        }
        BigInteger two = BigInteger.TWO;
        if (arcs.get(0).compareTo(two) > 0 || (arcs.get(0).compareTo(two) < 0 && arcs.get(1).compareTo(BigInteger.valueOf(39)) > 0)) {
            throw new IllegalArgumentException("invalid first arcs");
        }
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        List<BigInteger> values = new ArrayList<>();
        values.add(arcs.get(0).multiply(BigInteger.valueOf(40)).add(arcs.get(1)));
        values.addAll(arcs.subList(2, arcs.size()));
        BigInteger mask = BigInteger.valueOf(0x7f);
        for (BigInteger v : values) {
            List<Integer> tmp = new ArrayList<>();
            tmp.add(v.and(mask).intValue());
            v = v.shiftRight(7);
            while (v.signum() > 0) {
                tmp.add(0, 0x80 | v.and(mask).intValue());
                v = v.shiftRight(7);
            }
            for (int x : tmp) body.write(x);
        }
        return tlv(0x06, body.toByteArray());
    }

    // ── Times ───────────────────────────────────────────────────────────────

    private static boolean allDigits(String s) {
        if (s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) < '0' || s.charAt(i) > '9') return false;
        }
        return true;
    }

    private static int num(String s, int start, int len) {
        return Integer.parseInt(s.substring(start, start + len));
    }

    private static Instant fromParts(int y, int mo, int d, int h, int mi, int s) {
        if (mo < 1 || mo > 12 || y < 1 || d < 1 || d > YearMonth.of(y, mo).lengthOfMonth() || h > 23 || mi > 59 || s > 59) return null;
        return LocalDateTime.of(y, mo, d, h, mi, s).toInstant(ZoneOffset.UTC);
    }

    private static long fractionNanos(String f) {
        String t = f.length() > 9 ? f.substring(0, 9) : f;
        return Long.parseLong((t + "000000000").substring(0, 9));
    }

    /** UTCTime / GeneralizedTime as used in certificates, CRLs and OCSP (UTC "Z" only). */
    static Instant parseTime(Node n, String what) {
        String s = new String(n.body, StandardCharsets.ISO_8859_1);
        if (n.constructed || !s.endsWith("Z")) throw fail(what + ": invalid time");
        String core = s.substring(0, s.length() - 1);
        if (n.isUniv(Node.UTC_TIME)) {
            if (core.length() != 12 || !allDigits(core)) throw fail(what + ": invalid time");
            int yy = num(core, 0, 2);
            Instant t = fromParts(yy < 50 ? 2000 + yy : 1900 + yy, num(core, 2, 2), num(core, 4, 2), num(core, 6, 2), num(core, 8, 2), num(core, 10, 2));
            if (t == null) throw fail(what + ": invalid time");
            return t;
        }
        if (n.isUniv(Node.GENERALIZED_TIME)) {
            if (core.length() < 14 || !allDigits(core.substring(0, 14))) throw fail(what + ": invalid time");
            Instant t = fromParts(num(core, 0, 4), num(core, 4, 2), num(core, 6, 2), num(core, 8, 2), num(core, 10, 2), num(core, 12, 2));
            if (t == null) throw fail(what + ": invalid time");
            if (core.length() > 14) {
                if (core.charAt(14) != '.' || !allDigits(core.substring(15))) throw fail(what + ": invalid time");
                t = t.plusNanos(fractionNanos(core.substring(15)));
            }
            return t;
        }
        throw fail(what + ": invalid time");
    }

    /** TSTInfo.genTime: ^\d{14}(\.\d*[1-9])?Z$ with a valid calendar date. */
    static Instant parseGenTime(Node n) {
        if (!n.isUniv(Node.GENERALIZED_TIME) || n.constructed) throw fail("TSTInfo.genTime: expected GeneralizedTime");
        String s = new String(n.body, StandardCharsets.ISO_8859_1);
        int len = s.length();
        boolean canonical = len >= 15 && allDigits(s.substring(0, 14)) && s.charAt(len - 1) == 'Z'
                && (len == 15 || (s.charAt(14) == '.' && len >= 17 && allDigits(s.substring(15, len - 1)) && s.charAt(len - 2) != '0'));
        if (!canonical) {
            throw fail("Non-canonical genTime (must be YYYYMMDDHHMMSS[.f]Z without trailing zeros): \"" + s + "\"");
        }
        Instant t = fromParts(num(s, 0, 4), num(s, 4, 2), num(s, 6, 2), num(s, 8, 2), num(s, 10, 2), num(s, 12, 2));
        if (t == null) throw fail("Invalid calendar date in genTime \"" + s + "\"");
        if (len > 15) t = t.plusNanos(fractionNanos(s.substring(15, len - 1)));
        return t;
    }

    private static final DateTimeFormatter MILLIS = DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter SECONDS = DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC);

    static String fmtMillis(Instant t) {
        return MILLIS.format(t);
    }

    static String fmtSeconds(Instant t) {
        return SECONDS.format(t);
    }

    // ── PEM ─────────────────────────────────────────────────────────────────

    static boolean contains(byte[] hay, String needle) {
        return new String(hay, StandardCharsets.ISO_8859_1).contains(needle);
    }

    static List<byte[]> pemBlocks(byte[] data, String label) {
        String text = new String(data, StandardCharsets.ISO_8859_1);
        String begin = "-----BEGIN " + label + "-----";
        String end = "-----END " + label + "-----";
        List<byte[]> out = new ArrayList<>();
        int pos = 0;
        while ((pos = text.indexOf(begin, pos)) >= 0) {
            int bodyStart = pos + begin.length();
            int stop = text.indexOf(end, bodyStart);
            if (stop < 0) throw fail("unterminated PEM block");
            StringBuilder b64 = new StringBuilder();
            for (int i = bodyStart; i < stop; i++) {
                char c = text.charAt(i);
                if (!Character.isWhitespace(c)) b64.append(c);
            }
            try {
                out.add(Base64.getDecoder().decode(b64.toString()));
            } catch (IllegalArgumentException e) {
                throw fail("invalid PEM base64: " + e.getMessage());
            }
            pos = stop + end.length();
        }
        return out;
    }

    // ── RFC 4514 (§10) ──────────────────────────────────────────────────────

    private static final Map<String, String> SHORT_NAMES = Map.of(
            "2.5.4.3", "CN", "2.5.4.7", "L", "2.5.4.8", "ST", "2.5.4.10", "O", "2.5.4.11", "OU", "2.5.4.6", "C",
            "2.5.4.9", "STREET", "0.9.2342.19200300.100.1.25", "DC", "0.9.2342.19200300.100.1.1", "UID");

    private static String strictDecode(byte[] b, Charset cs) {
        try {
            return cs.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(b)).toString();
        } catch (CharacterCodingException e) {
            return null;
        }
    }

    private static String directoryString(Node v) {
        if (v.cls != Node.UNIVERSAL || v.constructed) return null;
        return switch (v.tag) {
            case 12 -> strictDecode(v.body, StandardCharsets.UTF_8);
            case 18, 19, 20, 22, 26 -> new String(v.body, StandardCharsets.ISO_8859_1);
            case 30 -> v.body.length % 2 == 0 ? strictDecode(v.body, StandardCharsets.UTF_16BE) : null;
            case 28 -> v.body.length % 4 == 0 ? strictDecode(v.body, Charset.forName("UTF-32BE")) : null;
            default -> null;
        };
    }

    private static String escapeDn(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' || c == '"' || c == '+' || c == ',' || c == ';' || c == '<' || c == '>') sb.append('\\').append(c);
            else if (c == '\0') sb.append("\\00");
            else sb.append(c);
        }
        String o = sb.toString();
        if (o.startsWith(" ") || o.startsWith("#")) o = "\\" + o;
        if (o.endsWith(" ") && !o.endsWith("\\ ")) o = o.substring(0, o.length() - 1) + "\\ ";
        return o;
    }

    static String rfc4514(byte[] nameDer) {
        List<Node> rdns = readOne(nameDer, "Name").seq("Name");
        List<String> out = new ArrayList<>();
        for (int i = rdns.size() - 1; i >= 0; i--) {
            List<String> parts = new ArrayList<>();
            for (Node atv : rdns.get(i).set("RelativeDistinguishedName")) {
                List<Node> k = atv.seq("AttributeTypeAndValue");
                if (k.size() != 2) throw fail("AttributeTypeAndValue: malformed");
                String oid = k.get(0).oid("AttributeType");
                String key = SHORT_NAMES.getOrDefault(oid, oid);
                String s = directoryString(k.get(1));
                parts.add(s != null ? key + "=" + escapeDn(s) : key + "=#" + hex(k.get(1).full));
            }
            out.add(String.join("+", parts));
        }
        return String.join(",", out);
    }
}
