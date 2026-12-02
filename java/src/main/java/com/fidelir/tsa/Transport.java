package com.fidelir.tsa;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;

/**
 * Performs one HTTP exchange and returns the body of a 200 response (docs/sdk-contract.md §5).
 * Implementations must fail on any other status, redirect, timeout, or a body longer than
 * {@link Request#maxBytes()}. Plug in proxies, mTLS, or test doubles here. Any exception thrown is reported
 * as a transport failure.
 */
@FunctionalInterface
public interface Transport {

    /**
     * One HTTP exchange performed by the SDK. {@code body} and {@code contentType} are null for GET.
     * {@code pinnedAddresses} carries the addresses validated by the network policy for
     * certificate-embedded URLs: the built-in transport dials one of them (TLS SNI and Host stay the
     * URL host), so the DNS answer checked by the policy is the answer used for the connection.
     */
    record Request(String method, String url, byte[] body, String contentType, int maxBytes, Duration timeout,
                   List<InetAddress> pinnedAddresses) {
        Request(String method, String url, byte[] body, String contentType, int maxBytes, Duration timeout) {
            this(method, url, body, contentType, maxBytes, timeout, null);
        }
    }

    byte[] send(Request request) throws Exception;

    /** Built-in transport: no redirects, no proxies, bounded body, overall per-request deadline. */
    static Transport defaultTransport() {
        return DefaultTransport.INSTANCE;
    }
}
