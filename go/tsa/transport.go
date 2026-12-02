package tsa

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// HTTPRequest is one HTTP exchange performed by the SDK (docs/sdk-contract.md §5).
type HTTPRequest struct {
	Method      string // GET | POST
	URL         string
	Body        []byte
	ContentType string
	MaxBytes    int64
	Timeout     time.Duration

	// pinnedIPs holds the addresses validated by the network policy for certificate-embedded URLs.
	// When set, DefaultTransport dials one of them (TLS SNI and Host stay the URL host), so the DNS
	// answer checked by the policy is the answer used for the connection (no rebinding window).
	pinnedIPs []netip.Addr
}

// Transport performs an HTTP request and returns the body of a 200 response. It must fail on any other
// status, redirect, timeout, or a body longer than MaxBytes. Plug in proxies, mTLS, or test doubles here.
type Transport func(ctx context.Context, req HTTPRequest) ([]byte, error)

// TransportError marks a network failure (as opposed to a verification failure).
type TransportError struct{ Msg string }

func (e *TransportError) Error() string { return e.Msg }

func transportErr(format string, a ...any) error {
	return &TransportError{Msg: fmt.Sprintf(format, a...)}
}

// pinnedClient is DefaultTransport's client with DialContext bound to the policy-validated addresses.
func pinnedClient(addrs []netip.Addr) *http.Client {
	dialer := &net.Dialer{}
	tr := &http.Transport{
		Proxy: nil, ForceAttemptHTTP2: true, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range addrs {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

var defaultClient = &http.Client{
	Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second},
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// DefaultTransport is the built-in transport: no redirects, no environment proxies, bounded body.
func DefaultTransport(ctx context.Context, r HTTPRequest) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	client := defaultClient
	if len(r.pinnedIPs) > 0 {
		client = pinnedClient(r.pinnedIPs)
	}
	var body io.Reader
	if r.Body != nil {
		body = bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, r.URL, body)
	if err != nil {
		return nil, transportErr("%s %s failed: %v", r.Method, r.URL, err)
	}
	req.Header.Set("User-Agent", userAgent)
	if r.ContentType != "" {
		req.Header.Set("Content-Type", r.ContentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, transportErr("%s %s failed: %v", r.Method, r.URL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, transportErr("%s %s returned HTTP %d", r.Method, r.URL, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, r.MaxBytes+1))
	if err != nil {
		return nil, transportErr("%s %s failed while reading response: %v", r.Method, r.URL, err)
	}
	if int64(len(data)) > r.MaxBytes {
		return nil, transportErr("%s %s response exceeded %d byte limit", r.Method, r.URL, r.MaxBytes)
	}
	return data, nil
}

type netCfg struct {
	ctx                 context.Context
	allowHTTP           bool
	allowPrivateNetwork bool
	timeout             time.Duration
	transport           Transport
}

// fetch runs one request through the configured transport and normalizes every failure to *TransportError.
func (n *netCfg) fetch(method, u string, maxBytes int64, body []byte, contentType string) ([]byte, error) {
	return n.fetchPinned(method, u, maxBytes, body, contentType, nil)
}

// fetchPinned is fetch with the policy-validated addresses pinned for the connection.
func (n *netCfg) fetchPinned(method, u string, maxBytes int64, body []byte, contentType string, addrs []netip.Addr) ([]byte, error) {
	t := n.transport
	if t == nil {
		t = DefaultTransport
	}
	data, err := t(n.ctx, HTTPRequest{Method: method, URL: u, Body: body, ContentType: contentType, MaxBytes: maxBytes, Timeout: n.timeout, pinnedIPs: addrs})
	if err != nil {
		var te *TransportError
		if errors.As(err, &te) {
			return nil, te
		}
		return nil, transportErr("%s %s failed: %v", method, u, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, transportErr("%s %s response exceeded %d byte limit", method, u, maxBytes)
	}
	return data, nil
}

func splitURL(u string) (scheme, host string, ok bool) {
	p, err := url.Parse(u)
	if err != nil {
		return "", "", false
	}
	return strings.ToLower(p.Scheme), p.Hostname(), true
}

func isHTTPURL(u string) bool {
	s, h, ok := splitURL(u)
	return ok && (s == "http" || s == "https") && h != ""
}

var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func blockedIP(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// policyViolation returns the reason a certificate-embedded URL is blocked, or "". DNS failure is a *TransportError.
func (n *netCfg) policyViolation(u string) (string, error) {
	reason, _, err := n.policyCheck(u)
	return reason, err
}

// policyCheck returns (block reason, validated addresses). The addresses are the DNS answers that
// passed the policy; callers pin them for the fetch (see HTTPRequest.pinnedIPs). With
// allowPrivateNetwork the policy is waived and no addresses are pinned.
func (n *netCfg) policyCheck(u string) (string, []netip.Addr, error) {
	scheme, host, ok := splitURL(u)
	if !ok || (scheme != "http" && scheme != "https") || host == "" {
		return "unsupported URL scheme", nil, nil
	}
	if scheme == "http" && !n.allowHTTP {
		return "plain HTTP not allowed", nil, nil
	}
	if n.allowPrivateNetwork {
		return "", nil, nil
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		ips, err := net.DefaultResolver.LookupNetIP(n.ctx, "ip", host)
		if err != nil {
			return "", nil, transportErr("cannot resolve host %s: %v", host, err)
		}
		addrs = ips
	}
	for _, a := range addrs {
		if blockedIP(a) {
			return "non-public address " + a.String(), nil, nil
		}
	}
	return "", addrs, nil
}
