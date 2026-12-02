package com.fidelir.tsa;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SdkTest {

    private static byte[] b(int... v) {
        byte[] out = new byte[v.length];
        for (int i = 0; i < v.length; i++) out[i] = (byte) v[i];
        return out;
    }

    @Test
    void pinnedTransportDialsValidatedAddress() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        AtomicReference<String> hostSeen = new AtomicReference<>();
        server.createContext("/x", ex -> {
            hostSeen.set(ex.getRequestHeaders().getFirst("Host"));
            byte[] body = "pinned".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.start();
        try {
            int port = server.getAddress().getPort();
            byte[] data = Transport.defaultTransport().send(new Transport.Request(
                    "GET", "http://pin.test:" + port + "/x", null, null, 1024, Duration.ofSeconds(5),
                    List.of(InetAddress.getByName("127.0.0.1"))));
            assertEquals("pinned", new String(data, StandardCharsets.UTF_8));
            assertTrue(hostSeen.get().startsWith("pin.test"), hostSeen.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void strictDer() {
        byte[] deep = b(0x05, 0x00);
        for (int i = 0; i < 40; i++) deep = Der.tlv(0x30, deep);
        Map<String, byte[]> cases = new LinkedHashMap<>();
        cases.put("indefinite length", b(0x30, 0x80, 0x00, 0x00));
        cases.put("non-minimal length", b(0x04, 0x81, 0x01, 0x00));
        cases.put("trailing bytes", b(0x05, 0x00, 0x05, 0x00));
        cases.put("invalid BOOLEAN", b(0x01, 0x01, 0x01));
        cases.put("non-minimal INTEGER", b(0x02, 0x02, 0x00, 0x01));
        cases.put("SET OF not sorted", b(0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01));
        cases.put("constructed primitive type", b(0x24, 0x03, 0x04, 0x01, 0x00));
        cases.put("truncated", b(0x30, 0x05, 0x05, 0x00));
        cases.put("nesting too deep", deep);
        for (Map.Entry<String, byte[]> c : cases.entrySet()) {
            Der.VerificationException e = assertThrows(Der.VerificationException.class, () -> Der.assertStrict(c.getValue()), c.getKey());
            assertTrue(e.getMessage().startsWith("Non-DER encoding: " + c.getKey()), c.getKey() + ": " + e.getMessage());
        }
        Der.assertStrict(b(0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02));
    }

    @Test
    void networkPolicy() throws TransportException {
        Net n = new Net(false, false, Config.DEFAULT_TIMEOUT, null);
        Map<String, String> cases = new LinkedHashMap<>();
        cases.put("ftp://example.com/x", "unsupported URL scheme");
        cases.put("file:///etc/passwd", "unsupported URL scheme");
        cases.put("http://93.184.216.34/ca.cer", "plain HTTP not allowed");
        cases.put("https://127.0.0.1/x", "non-public address 127.0.0.1");
        cases.put("https://10.1.2.3/x", "non-public address 10.1.2.3");
        cases.put("https://[::1]/x", "non-public address ::1");
        cases.put("https://[::ffff:192.168.1.1]/x", "non-public address ::ffff:192.168.1.1");
        cases.put("https://[fe80::1]/x", "non-public address fe80::1");
        cases.put("https://[FC00:0:0:0:0:0:0:5]/x", "non-public address fc00::5");
        cases.put("https://100.64.0.1/x", "non-public address 100.64.0.1");
        cases.put("https://93.184.216.34/x", null);
        cases.put("https://[2606:2800:220:1::1]/x", null);
        for (Map.Entry<String, String> c : cases.entrySet()) {
            assertEquals(c.getValue(), n.policyViolation(c.getKey()), c.getKey());
        }
        Net relaxed = new Net(true, true, Config.DEFAULT_TIMEOUT, null);
        assertNull(relaxed.policyViolation("http://127.0.0.1/x"));
        assertEquals("1:0:0:1::1", Net.formatIp(Net.parseIpv6("1:0:0:1:0:0:0:1")));
        assertNull(Net.parseIpv6("1::2::3"));
        assertNull(Net.parseIpv4("010.0.0.1"));
    }

    @Test
    void verifyUsageErrors() {
        List<Object[]> cases = new ArrayList<>();
        Models.VerifyOptions o;

        o = new Models.VerifyOptions();
        o.data = b(1);
        cases.add(new Object[] {"no token", o, "input"});

        o = new Models.VerifyOptions();
        o.token = b(0x30, 0);
        cases.add(new Object[] {"no input", o, "input"});

        o = new Models.VerifyOptions();
        o.token = b(0x30, 0);
        o.data = b(1);
        o.digest = b(1);
        cases.add(new Object[] {"two inputs", o, "input"});

        for (String nonce : new String[] {"", "xyz", "12\n"}) {
            o = new Models.VerifyOptions();
            o.token = b(0x30, 0);
            o.data = b();
            o.nonce = nonce;
            cases.add(new Object[] {"nonce " + nonce, o, "input"});
        }

        o = new Models.VerifyOptions();
        o.token = b(0x30, 0);
        o.data = b();
        o.ocspUrl = "file:///x";
        cases.add(new Object[] {"ocsp scheme", o, "input"});

        o = new Models.VerifyOptions();
        o.token = b(0x30, 0);
        o.data = b();
        o.offline = true;
        cases.add(new Object[] {"offline without ca", o, "input"});

        o = new Models.VerifyOptions();
        o.token = b(0x30, 0);
        o.data = b();
        o.timeout = Duration.ZERO;
        cases.add(new Object[] {"zero timeout", o, "input"});

        o = new Models.VerifyOptions();
        o.token = b(0x30, 0);
        o.data = b();
        o.ca = "junk".getBytes(StandardCharsets.US_ASCII);
        cases.add(new Object[] {"bad ca", o, "trustAnchor"});

        for (Object[] c : cases) {
            Models.VerifyResult r = FidelirTsa.verify((Models.VerifyOptions) c[1]);
            assertFalse(r.valid, (String) c[0]);
            assertEquals(1, r.exitCode, (String) c[0]);
            assertEquals("usage", r.error.category(), (String) c[0]);
            assertEquals(c[2], r.error.step(), (String) c[0]);
        }
    }

    @Test
    void verifyCaFetchTransportError() {
        Models.VerifyOptions o = new Models.VerifyOptions();
        o.token = b(0x30, 0);
        o.data = b();
        o.transport = req -> {
            throw new IOException("boom");
        };
        Models.VerifyResult r = FidelirTsa.verify(o);
        assertEquals("transport", r.error.category());
        assertEquals("trustAnchor", r.error.step());
        assertEquals(1, r.exitCode);
        assertTrue(r.error.message().contains("boom"));
    }

    private static byte[] rejectionResponse() {
        byte[] text = Der.seq(Der.tlv(0x0c, "bad".getBytes(StandardCharsets.UTF_8)), Der.tlv(0x0c, "worse".getBytes(StandardCharsets.UTF_8)));
        return Der.seq(Der.seq(b(0x02, 0x01, 0x02), text, b(0x03, 0x02, 0x02, 0x84)));
    }

    @Test
    void stampRejection() {
        byte[] resp = rejectionResponse();
        AtomicReference<Transport.Request> seen = new AtomicReference<>();
        Models.StampOptions o = new Models.StampOptions();
        o.data = "doc".getBytes(StandardCharsets.UTF_8);
        o.transport = req -> {
            seen.set(req);
            return resp;
        };
        Models.StampResult r = FidelirTsa.stamp(o);
        assertFalse(r.ok);
        assertEquals(2, r.exitCode);
        assertEquals("rejection", r.status);
        assertEquals("TSA rejected request: status=rejection, failInfo=badAlg,badDataFormat, statusString=bad; worse", r.error.message());
        Transport.Request req = seen.get();
        assertEquals("POST", req.method());
        assertEquals(Config.DEFAULT_TSA_URL, req.url());
        assertEquals("application/timestamp-query", req.contentType());
        assertEquals(Config.MAX_HTTP_BYTES, req.maxBytes());
        Der.assertStrict(req.body());
    }

    @Test
    void stampUsageAndTransport() {
        List<Object[]> cases = new ArrayList<>();
        Models.StampOptions o;

        cases.add(new Object[] {"no input", new Models.StampOptions(), "usage", "input"});

        o = new Models.StampOptions();
        o.data = b();
        o.hashAlg = "md5";
        cases.add(new Object[] {"bad hash", o, "usage", "input"});

        o = new Models.StampOptions();
        o.digest = b(1, 2);
        cases.add(new Object[] {"digest length", o, "usage", "input"});

        o = new Models.StampOptions();
        o.data = b();
        o.tsaUrl = "file:///x";
        cases.add(new Object[] {"url scheme", o, "usage", "input"});

        o = new Models.StampOptions();
        o.data = b();
        o.policyOid = "x.y";
        cases.add(new Object[] {"bad policy", o, "usage", "input"});

        o = new Models.StampOptions();
        o.data = b();
        o.transport = req -> new byte[req.maxBytes() + 1];
        cases.add(new Object[] {"oversize", o, "transport", "http"});

        o = new Models.StampOptions();
        o.stream = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("read failed");
            }
        };
        cases.add(new Object[] {"stream error", o, "io", "input"});

        for (Object[] c : cases) {
            Models.StampResult r = FidelirTsa.stamp((Models.StampOptions) c[1]);
            assertFalse(r.ok, (String) c[0]);
            assertNotNull(r.error, (String) c[0]);
            assertEquals(c[2], r.error.category(), (String) c[0]);
            assertEquals(c[3], r.error.step(), (String) c[0]);
        }
    }

    @Test
    void stampConcurrent() throws Exception {
        byte[] resp = rejectionResponse();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Future<Models.StampResult>> futures = new ArrayList<>();
            for (int i = 0; i < 32; i++) {
                futures.add(pool.submit(() -> {
                    Models.StampOptions o = new Models.StampOptions();
                    o.stream = new ByteArrayInputStream("doc".getBytes(StandardCharsets.UTF_8));
                    o.transport = req -> resp;
                    return FidelirTsa.stamp(o);
                }));
            }
            for (Future<Models.StampResult> f : futures) assertEquals("verification", f.get().error.category());
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void defaultTransportRefusesRedirects() throws Exception {
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.createContext("/", ex -> {
            ex.getResponseHeaders().add("Location", "/elsewhere");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        srv.start();
        try {
            String url = "http://127.0.0.1:" + srv.getAddress().getPort() + "/";
            TransportException e = assertThrows(TransportException.class,
                    () -> Transport.defaultTransport().send(new Transport.Request("GET", url, null, null, 10, Duration.ofSeconds(5))));
            assertTrue(e.getMessage().contains("HTTP 302"), e.getMessage());
        } finally {
            srv.stop(0);
        }
    }

    @Test
    void defaultTransportEnforcesMaxBytes() throws Exception {
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.createContext("/", ex -> {
            byte[] body = new byte[4096];
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        srv.start();
        try {
            String url = "http://127.0.0.1:" + srv.getAddress().getPort() + "/";
            TransportException e = assertThrows(TransportException.class,
                    () -> Transport.defaultTransport().send(new Transport.Request("GET", url, null, null, 100, Duration.ofSeconds(5))));
            assertTrue(e.getMessage().contains("exceeded 100 byte limit"), e.getMessage());
            byte[] ok = Transport.defaultTransport().send(new Transport.Request("GET", url, null, null, 4096, Duration.ofSeconds(5)));
            assertEquals(4096, ok.length);
        } finally {
            srv.stop(0);
        }
    }

    @Test
    void rfc4514() {
        byte[] c = Der.tlv(0x31, Der.seq(Der.encodeOid("2.5.4.6"), Der.tlv(0x13, "MD".getBytes(StandardCharsets.US_ASCII))));
        byte[] o = Der.tlv(0x31, Der.seq(Der.encodeOid("2.5.4.10"), Der.tlv(0x0c, "Fidelir, SRL".getBytes(StandardCharsets.UTF_8))));
        byte[] cn = Der.tlv(0x31, Der.seq(Der.encodeOid("2.5.4.3"), Der.tlv(0x0c, " Root#1 ".getBytes(StandardCharsets.UTF_8))));
        assertEquals("CN=\\ Root#1\\ ,O=Fidelir\\, SRL,C=MD", Der.rfc4514(Der.seq(c, o, cn)));
    }

    @Test
    void integersAndTimes() {
        assertEquals("-1", Der.intHex(new java.math.BigInteger(b(0xff))));
        assertEquals("80", Der.intHex(new java.math.BigInteger(b(0x00, 0x80))));
        assertEquals("1.2.840.113549.1.1.11", Der.decodeOid(java.util.Arrays.copyOfRange(Der.encodeOid("1.2.840.113549.1.1.11"), 2, 11)));
        assertThrows(IllegalArgumentException.class, () -> Der.encodeOid("3.1"));
        Der.Node t = Der.readOne(Der.tlv(0x18, "20260102030405.12Z".getBytes(StandardCharsets.US_ASCII)), "t");
        assertEquals("2026-01-02T03:04:05.120Z", Der.fmtMillis(Der.parseGenTime(t)));
        Der.Node bad = Der.readOne(Der.tlv(0x18, "20260230030405Z".getBytes(StandardCharsets.US_ASCII)), "t");
        assertThrows(Der.VerificationException.class, () -> Der.parseGenTime(bad));
        Der.Node trailing = Der.readOne(Der.tlv(0x18, "20260102030405.10Z".getBytes(StandardCharsets.US_ASCII)), "t");
        assertThrows(Der.VerificationException.class, () -> Der.parseGenTime(trailing));
    }

    @Test
    void verifyResultJsonOrder() {
        Models.VerifyResult r = new Models.VerifyResult();
        r.checks.put("structure", new Models.CheckResult(true, "a"));
        r.checks.put("cmsSignature", new Models.CheckResult(false, "b \"q\"\n"));
        String s = r.toJson();
        assertTrue(s.indexOf("\"structure\"") < s.indexOf("\"cmsSignature\""), s);
        assertTrue(s.contains("\"warnings\": []"), s);
        assertTrue(s.contains("b \\\"q\\\"\\n"), s);
        assertFalse(new Models.StampResult().toJson().contains("tokenOut"));
    }
}
