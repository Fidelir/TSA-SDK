package com.fidelir.tsa;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

final class DefaultTransport implements Transport {

    static final DefaultTransport INSTANCE = new DefaultTransport();

    private static final HttpClient CLIENT = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .proxy(HttpClient.Builder.NO_PROXY)
            .version(HttpClient.Version.HTTP_1_1)
            .build();

    private DefaultTransport() {}

    /** Accumulates at most maxBytes, cancelling the exchange as soon as the limit is exceeded. */
    private static final class BoundedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final int maxBytes;
        private final String label;
        private final ByteArrayOutputStream buf = new ByteArrayOutputStream();
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private Flow.Subscription subscription;

        BoundedBody(int maxBytes, String label) {
            this.maxBytes = maxBytes;
            this.label = label;
        }

        @Override
        public CompletionStage<byte[]> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription s) {
            subscription = s;
            s.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            if (result.isDone()) return;
            for (ByteBuffer b : items) {
                if (buf.size() + b.remaining() > maxBytes) {
                    result.completeExceptionally(new TransportException(label + " response exceeded " + maxBytes + " byte limit"));
                    subscription.cancel();
                    return;
                }
                byte[] chunk = new byte[b.remaining()];
                b.get(chunk);
                buf.write(chunk, 0, chunk.length);
            }
        }

        @Override
        public void onError(Throwable t) {
            result.completeExceptionally(t);
        }

        @Override
        public void onComplete() {
            result.complete(buf.toByteArray());
        }
    }

    @Override
    public byte[] send(Request r) throws TransportException {
        if (r.pinnedAddresses() != null && !r.pinnedAddresses().isEmpty()) return pinnedSend(r);
        String label = r.method() + " " + r.url();
        long millis = r.timeout().toMillis();
        HttpRequest.Builder b;
        try {
            b = HttpRequest.newBuilder(URI.create(r.url())).timeout(r.timeout()).header("User-Agent", Config.USER_AGENT);
        } catch (IllegalArgumentException e) {
            throw new TransportException(label + " failed: " + e.getMessage());
        }
        if (r.body() != null) {
            if (r.contentType() != null) b.header("Content-Type", r.contentType());
            b.method(r.method(), HttpRequest.BodyPublishers.ofByteArray(r.body()));
        } else {
            b.method(r.method(), HttpRequest.BodyPublishers.noBody());
        }
        HttpResponse.BodyHandler<byte[]> handler = info -> info.statusCode() == 200
                ? new BoundedBody(r.maxBytes(), label)
                : HttpResponse.BodySubscribers.replacing(null);
        CompletableFuture<HttpResponse<byte[]>> future;
        try {
            future = CLIENT.sendAsync(b.build(), handler);
        } catch (IllegalArgumentException e) {
            throw new TransportException(label + " failed: " + e.getMessage());
        }
        try {
            HttpResponse<byte[]> resp = future.get(millis, TimeUnit.MILLISECONDS);
            if (resp.statusCode() != 200) throw new TransportException(label + " returned HTTP " + resp.statusCode());
            return resp.body();
        } catch (TimeoutException e) {
            future.cancel(true);
            throw new TransportException(label + " failed: timed out after " + fmtSeconds(millis) + "s");
        } catch (InterruptedException e) {
            future.cancel(true);
            Thread.currentThread().interrupt();
            throw new TransportException(label + " failed: interrupted");
        } catch (CancellationException e) {
            throw new TransportException(label + " failed: cancelled");
        } catch (ExecutionException e) {
            for (Throwable t = e.getCause(); t != null; t = t.getCause()) {
                if (t instanceof TransportException te) throw te;
            }
            Throwable cause = e.getCause();
            if (cause instanceof java.net.http.HttpTimeoutException) {
                throw new TransportException(label + " failed: timed out after " + fmtSeconds(millis) + "s");
            }
            String msg = cause == null ? "unknown error" : cause.getMessage() != null ? cause.getMessage() : cause.getClass().getSimpleName();
            throw new TransportException(label + " failed: " + msg);
        }
    }

    // ── Pinned transport (policy-validated addresses for certificate-embedded URLs) ──

    /**
     * HTTP/1.1 exchange over a direct socket to one of the policy-validated addresses. TLS SNI and
     * endpoint identification use the URL host, so the DNS answer checked by the policy is the
     * answer used for the connection (no rebinding window).
     */
    private byte[] pinnedSend(Request r) throws TransportException {
        String label = r.method() + " " + r.url();
        URI uri;
        try {
            uri = URI.create(r.url());
        } catch (IllegalArgumentException e) {
            throw new TransportException(label + " failed: " + e.getMessage());
        }
        boolean https = "https".equalsIgnoreCase(uri.getScheme());
        String host = uri.getHost();
        int port = uri.getPort() >= 0 ? uri.getPort() : https ? 443 : 80;
        String target = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        if (uri.getRawQuery() != null) target += "?" + uri.getRawQuery();
        int timeoutMs = (int) Math.min(Integer.MAX_VALUE, Math.max(1, r.timeout().toMillis()));
        Exception last = null;
        for (InetAddress addr : r.pinnedAddresses()) {
            try {
                return pinnedOnce(r, uri, https, host, port, target, addr, timeoutMs);
            } catch (TransportException e) {
                throw e;
            } catch (Exception e) {
                last = e;
            }
        }
        throw new TransportException(label + " failed: " + (last == null ? "no validated address" : last.getMessage()));
    }

    private byte[] pinnedOnce(Request r, URI uri, boolean https, String host, int port, String target,
                              InetAddress addr, int timeoutMs) throws Exception {
        String label = r.method() + " " + r.url();
        Socket raw = new Socket();
        raw.connect(new InetSocketAddress(addr, port), timeoutMs);
        raw.setSoTimeout(timeoutMs);
        Socket connected = raw;
        if (https) {
            SSLSocket tls = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault())
                    .createSocket(raw, host, port, true);
            SSLParameters params = tls.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            tls.setSSLParameters(params);
            tls.startHandshake();
            connected = tls;
        }
        try (Socket sock = connected) {
            StringBuilder head = new StringBuilder();
            head.append(r.method()).append(' ').append(target).append(" HTTP/1.1\r\n");
            head.append("Host: ").append(uri.getRawAuthority()).append("\r\n");
            head.append("User-Agent: ").append(Config.USER_AGENT).append("\r\n");
            if (r.contentType() != null) head.append("Content-Type: ").append(r.contentType()).append("\r\n");
            if (r.body() != null) head.append("Content-Length: ").append(r.body().length).append("\r\n");
            head.append("Connection: close\r\n\r\n");
            OutputStream out = sock.getOutputStream();
            out.write(head.toString().getBytes(StandardCharsets.ISO_8859_1));
            if (r.body() != null) out.write(r.body());
            out.flush();
            return readResponse(sock.getInputStream(), r, label);
        }
    }

    private byte[] readResponse(InputStream in, Request r, String label) throws Exception {
        String statusLine = readLine(in);
        if (statusLine == null) throw new EOFException("connection closed without a response");
        String[] parts = statusLine.split(" ", 3);
        int status = parts.length >= 2 ? Integer.parseInt(parts[1]) : -1;
        Map<String, String> headers = new LinkedHashMap<>();
        String line;
        while ((line = readLine(in)) != null && !line.isEmpty()) {
            int colon = line.indexOf(':');
            if (colon > 0) headers.put(line.substring(0, colon).trim().toLowerCase(java.util.Locale.ROOT),
                    line.substring(colon + 1).trim());
        }
        if (status != 200) throw new TransportException(label + " returned HTTP " + status);
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        if ("chunked".equalsIgnoreCase(headers.getOrDefault("transfer-encoding", ""))) {
            readChunked(in, body, r, label);
        } else if (headers.containsKey("content-length")) {
            int len = Integer.parseInt(headers.get("content-length"));
            if (len > r.maxBytes()) throw new TransportException(label + " response exceeded " + r.maxBytes() + " byte limit");
            readExactly(in, body, len, r, label);
        } else {
            readToEnd(in, body, r, label);
        }
        return body.toByteArray();
    }

    private void readExactly(InputStream in, ByteArrayOutputStream body, int len, Request r, String label) throws Exception {
        byte[] buf = new byte[8192];
        int remaining = len;
        while (remaining > 0) {
            int n = in.read(buf, 0, Math.min(buf.length, remaining));
            if (n < 0) throw new EOFException("connection closed mid-body");
            body.write(buf, 0, n);
            remaining -= n;
        }
        if (body.size() > r.maxBytes()) throw new TransportException(label + " response exceeded " + r.maxBytes() + " byte limit");
    }

    private void readToEnd(InputStream in, ByteArrayOutputStream body, Request r, String label) throws Exception {
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) >= 0) {
            body.write(buf, 0, n);
            if (body.size() > r.maxBytes()) throw new TransportException(label + " response exceeded " + r.maxBytes() + " byte limit");
        }
    }

    private void readChunked(InputStream in, ByteArrayOutputStream body, Request r, String label) throws Exception {
        for (;;) {
            String sizeLine = readLine(in);
            if (sizeLine == null) throw new EOFException("connection closed mid-chunk");
            int size = Integer.parseInt(sizeLine.split(";", 2)[0].trim(), 16);
            if (size == 0) {
                String trailer;
                while ((trailer = readLine(in)) != null && !trailer.isEmpty()) {
                    // discard trailers
                }
                return;
            }
            readExactly(in, body, size, r, label);
            int cr = in.read();
            int lf = in.read();
            if (cr != '\r' || lf != '\n') throw new IOException("malformed chunk terminator");
        }
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        int c;
        boolean any = false;
        while ((c = in.read()) >= 0) {
            any = true;
            if (c == '\n') break;
            line.write(c);
        }
        if (!any && line.size() == 0) return null;
        byte[] b = line.toByteArray();
        int len = b.length;
        if (len > 0 && b[len - 1] == '\r') len--;
        return new String(b, 0, len, StandardCharsets.ISO_8859_1);
    }

    private static String fmtSeconds(long millis) {
        return millis % 1000 == 0 ? Long.toString(millis / 1000) : String.valueOf(millis / 1000.0);
    }
}
