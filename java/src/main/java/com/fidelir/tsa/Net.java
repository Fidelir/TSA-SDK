package com.fidelir.tsa;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Per-call network settings: transport, timeout and the policy for certificate-embedded URLs. */
final class Net {

    final boolean allowHttp;
    final boolean allowPrivateNetwork;
    final Duration timeout;
    final Transport transport;

    Net(boolean allowHttp, boolean allowPrivateNetwork, Duration timeout, Transport transport) {
        this.allowHttp = allowHttp;
        this.allowPrivateNetwork = allowPrivateNetwork;
        this.timeout = timeout;
        this.transport = transport != null ? transport : DefaultTransport.INSTANCE;
    }

    byte[] fetch(String method, String url, int maxBytes, byte[] body, String contentType) throws TransportException {
        return fetch(method, url, maxBytes, body, contentType, null);
    }

    byte[] fetch(String method, String url, int maxBytes, byte[] body, String contentType,
                 List<InetAddress> pinnedAddresses) throws TransportException {
        byte[] data;
        try {
            data = transport.send(new Transport.Request(method, url, body, contentType, maxBytes, timeout, pinnedAddresses));
        } catch (TransportException e) {
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new TransportException(method + " " + url + " failed: interrupted");
        } catch (Exception e) {
            throw new TransportException(method + " " + url + " failed: " + e.getMessage());
        }
        if (data == null || data.length > maxBytes) {
            throw new TransportException(method + " " + url + " response exceeded " + maxBytes + " byte limit");
        }
        return data;
    }

    byte[] get(String url, int maxBytes) throws TransportException {
        return fetch("GET", url, maxBytes, null, null);
    }

    byte[] get(String url, int maxBytes, List<InetAddress> pinnedAddresses) throws TransportException {
        return fetch("GET", url, maxBytes, null, null, pinnedAddresses);
    }

    /** (Block reason, validated addresses) for a certificate-embedded URL. */
    record PolicyCheck(String reason, List<InetAddress> addresses) {}

    /**
     * The DNS answers that passed the policy, for pinning the fetch; null addresses when the
     * policy is waived (allowPrivateNetwork). DNS failure throws TransportException.
     */
    PolicyCheck policyCheck(String url) throws TransportException {
        String[] sh = split(url);
        if (sh == null || !(sh[0].equals("http") || sh[0].equals("https")) || sh[1].isEmpty())
            return new PolicyCheck("unsupported URL scheme", null);
        if (sh[0].equals("http") && !allowHttp) return new PolicyCheck("plain HTTP not allowed", null);
        if (allowPrivateNetwork) return new PolicyCheck(null, null);
        String host = sh[1];
        List<byte[]> addrBytes = new ArrayList<>();
        List<InetAddress> addrs = new ArrayList<>();
        byte[] literal = host.indexOf(':') >= 0 ? parseIpv6(host) : parseIpv4(host);
        if (literal != null) {
            addrBytes.add(literal);
        } else if (host.indexOf(':') >= 0) {
            throw new TransportException("cannot resolve host " + host + ": invalid IPv6 literal");
        } else {
            try {
                for (InetAddress a : InetAddress.getAllByName(host)) {
                    addrBytes.add(a.getAddress());
                    addrs.add(a);
                }
            } catch (UnknownHostException | SecurityException e) {
                throw new TransportException("cannot resolve host " + host + ": " + e.getMessage());
            }
        }
        for (byte[] b : addrBytes) {
            if (blockedIp(b)) return new PolicyCheck("non-public address " + formatIp(b), null);
        }
        if (addrs.isEmpty()) {
            for (byte[] b : addrBytes) {
                try {
                    addrs.add(InetAddress.getByAddress(b));
                } catch (UnknownHostException e) {
                    throw new TransportException("cannot resolve host " + host + ": " + e.getMessage());
                }
            }
        }
        return new PolicyCheck(null, addrs);
    }

    /** The reason a certificate-embedded URL is blocked, or null. DNS failure throws TransportException. */
    String policyViolation(String url) throws TransportException {
        String[] sh = split(url);
        if (sh == null || !(sh[0].equals("http") || sh[0].equals("https")) || sh[1].isEmpty()) return "unsupported URL scheme";
        if (sh[0].equals("http") && !allowHttp) return "plain HTTP not allowed";
        if (allowPrivateNetwork) return null;
        String host = sh[1];
        List<byte[]> addrs = new ArrayList<>();
        byte[] literal = host.indexOf(':') >= 0 ? parseIpv6(host) : parseIpv4(host);
        if (literal != null) {
            addrs.add(literal);
        } else if (host.indexOf(':') >= 0) {
            throw new TransportException("cannot resolve host " + host + ": invalid IPv6 literal");
        } else {
            try {
                for (InetAddress a : InetAddress.getAllByName(host)) addrs.add(a.getAddress());
            } catch (UnknownHostException | SecurityException e) {
                throw new TransportException("cannot resolve host " + host + ": " + e.getMessage());
            }
        }
        for (byte[] a : addrs) {
            if (blockedIp(a)) return "non-public address " + formatIp(a);
        }
        return null;
    }

    // ── URL / IP helpers ────────────────────────────────────────────────────

    private static boolean schemeChar(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.';
    }

    /** [scheme, host] lower-cased per RFC 3986 authority syntax, or null when there is no scheme. */
    static String[] split(String url) {
        int colon = url.indexOf(':');
        if (colon <= 0) return null;
        String s = url.substring(0, colon);
        for (int i = 0; i < s.length(); i++) {
            if (!schemeChar(s.charAt(i))) return null;
        }
        String scheme = s.toLowerCase(Locale.ROOT);
        String rest = url.substring(colon + 1);
        if (!rest.startsWith("//")) return new String[] {scheme, ""};
        String after = rest.substring(2);
        int end = after.length();
        for (int i = 0; i < after.length(); i++) {
            char c = after.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                end = i;
                break;
            }
        }
        String authority = after.substring(0, end);
        int at = authority.lastIndexOf('@');
        String hostport = at >= 0 ? authority.substring(at + 1) : authority;
        String h;
        if (hostport.startsWith("[")) {
            int close = hostport.indexOf(']');
            h = close < 0 ? hostport.substring(1) : hostport.substring(1, close);
        } else {
            int p = hostport.indexOf(':');
            h = p < 0 ? hostport : hostport.substring(0, p);
        }
        return new String[] {scheme, h.toLowerCase(Locale.ROOT)};
    }

    static boolean isHttpUrl(String url) {
        String[] sh = split(url);
        return sh != null && (sh[0].equals("http") || sh[0].equals("https")) && !sh[1].isEmpty();
    }

    static byte[] parseIpv4(String s) {
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) return null;
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            String p = parts[i];
            if (p.isEmpty() || p.length() > 3 || (p.length() > 1 && p.charAt(0) == '0')) return null;
            int v = 0;
            for (int k = 0; k < p.length(); k++) {
                char c = p.charAt(k);
                if (c < '0' || c > '9') return null;
                v = v * 10 + (c - '0');
            }
            if (v > 255) return null;
            out[i] = (byte) v;
        }
        return out;
    }

    private static List<Integer> words(String part, boolean allowV4Tail) {
        List<Integer> out = new ArrayList<>();
        if (part.isEmpty()) return out;
        String[] groups = part.split(":", -1);
        for (int i = 0; i < groups.length; i++) {
            String g = groups[i];
            if (allowV4Tail && i == groups.length - 1 && g.indexOf('.') >= 0) {
                byte[] v4 = parseIpv4(g);
                if (v4 == null) return null;
                out.add((v4[0] & 0xff) << 8 | (v4[1] & 0xff));
                out.add((v4[2] & 0xff) << 8 | (v4[3] & 0xff));
                continue;
            }
            if (g.isEmpty() || g.length() > 4) return null;
            int v = 0;
            for (int k = 0; k < g.length(); k++) {
                char c = g.charAt(k);
                int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
                if (d < 0) return null;
                v = v << 4 | d;
            }
            out.add(v);
        }
        return out;
    }

    static byte[] parseIpv6(String s) {
        int pct = s.indexOf('%');
        if (pct >= 0) s = s.substring(0, pct);
        String[] halves = s.split("::", -1);
        if (halves.length > 2) return null;
        List<Integer> head = words(halves[0], halves.length == 1);
        List<Integer> tail = halves.length == 2 ? words(halves[1], true) : List.of();
        if (head == null || tail == null) return null;
        int total = head.size() + tail.size();
        if (halves.length == 1 ? total != 8 : total > 7) return null;
        byte[] out = new byte[16];
        for (int i = 0; i < head.size(); i++) {
            out[2 * i] = (byte) (head.get(i) >> 8);
            out[2 * i + 1] = (byte) (int) head.get(i);
        }
        int off = 8 - tail.size();
        for (int i = 0; i < tail.size(); i++) {
            out[2 * (off + i)] = (byte) (tail.get(i) >> 8);
            out[2 * (off + i) + 1] = (byte) (int) tail.get(i);
        }
        return out;
    }

    private static final long[][] V4_BLOCKED = {
        {0x00000000L, 8}, {0x0a000000L, 8}, {0x64400000L, 10}, {0x7f000000L, 8}, {0xa9fe0000L, 16}, {0xac100000L, 12},
        {0xc0000000L, 24}, {0xc0a80000L, 16}, {0xc6120000L, 15}, {0xe0000000L, 4}, {0xf0000000L, 4},
    };

    private static boolean blockedV4(byte[] b, int off) {
        long v = (b[off] & 0xffL) << 24 | (b[off + 1] & 0xffL) << 16 | (b[off + 2] & 0xffL) << 8 | (b[off + 3] & 0xffL);
        for (long[] n : V4_BLOCKED) {
            int shift = 32 - (int) n[1];
            if (v >> shift == n[0] >> shift) return true;
        }
        return false;
    }

    private static boolean isV4Mapped(byte[] b) {
        for (int i = 0; i < 10; i++) {
            if (b[i] != 0) return false;
        }
        return b[10] == (byte) 0xff && b[11] == (byte) 0xff;
    }

    static boolean blockedIp(byte[] b) {
        if (b.length == 4) return blockedV4(b, 0);
        if (isV4Mapped(b)) return blockedV4(b, 12);
        boolean zeroPrefix = true;
        for (int i = 0; i < 15; i++) {
            if (b[i] != 0) zeroPrefix = false;
        }
        int b0 = b[0] & 0xff;
        int b1 = b[1] & 0xff;
        return (zeroPrefix && (b[15] == 0 || b[15] == 1))
                || (b0 & 0xfe) == 0xfc
                || (b0 == 0xfe && (b1 & 0xc0) == 0x80)
                || (b0 == 0xfe && (b1 & 0xc0) == 0xc0)
                || b0 == 0xff;
    }

    private static String dotted(byte[] b, int off) {
        return (b[off] & 0xff) + "." + (b[off + 1] & 0xff) + "." + (b[off + 2] & 0xff) + "." + (b[off + 3] & 0xff);
    }

    /** RFC 5952 text form; IPv4-mapped addresses as ::ffff:a.b.c.d. */
    static String formatIp(byte[] b) {
        if (b.length == 4) return dotted(b, 0);
        if (isV4Mapped(b)) return "::ffff:" + dotted(b, 12);
        int[] w = new int[8];
        for (int i = 0; i < 8; i++) w[i] = (b[2 * i] & 0xff) << 8 | (b[2 * i + 1] & 0xff);
        int bestStart = -1;
        int bestLen = 1;
        for (int i = 0; i < 8; ) {
            if (w[i] != 0) {
                i++;
                continue;
            }
            int j = i;
            while (j < 8 && w[j] == 0) j++;
            if (j - i > bestLen) {
                bestStart = i;
                bestLen = j - i;
            }
            i = j;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i == bestStart) {
                sb.append("::");
                i += bestLen - 1;
                continue;
            }
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != ':') sb.append(':');
            sb.append(Integer.toHexString(w[i]));
        }
        return sb.toString();
    }
}
