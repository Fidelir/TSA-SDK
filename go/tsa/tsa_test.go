package tsa

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStrictDER(t *testing.T) {
	deep := []byte{0x05, 0x00}
	for i := 0; i < 40; i++ {
		deep = append([]byte{0x30, byte(len(deep))}, deep...)
	}
	cases := map[string]struct {
		der    []byte
		reason string
	}{
		"indefinite":       {[]byte{0x30, 0x80, 0x00, 0x00}, "indefinite length"},
		"non-minimal len":  {[]byte{0x04, 0x81, 0x01, 0x00}, "non-minimal length"},
		"trailing":         {[]byte{0x05, 0x00, 0x05, 0x00}, "trailing bytes"},
		"boolean":          {[]byte{0x01, 0x01, 0x01}, "invalid BOOLEAN"},
		"integer":          {[]byte{0x02, 0x02, 0x00, 0x01}, "non-minimal INTEGER"},
		"set order":        {[]byte{0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01}, "SET OF not sorted"},
		"constructed prim": {[]byte{0x24, 0x03, 0x04, 0x01, 0x00}, "constructed primitive type"},
		"truncated":        {[]byte{0x30, 0x05, 0x05, 0x00}, "truncated"},
		"deep":             {deep[:len(deep):len(deep)], "nesting too deep"},
	}
	for name, c := range cases {
		err := assertStrictDER(c.der)
		if err == nil || !strings.Contains(err.Error(), "Non-DER encoding: "+c.reason) {
			t.Errorf("%s: got %v, want reason %q", name, err, c.reason)
		}
	}
	if err := assertStrictDER([]byte{0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}); err != nil {
		t.Errorf("sorted SET rejected: %v", err)
	}
}

func TestNetworkPolicy(t *testing.T) {
	n := &netCfg{ctx: context.Background()}
	cases := map[string]string{
		"ftp://example.com/x":            "unsupported URL scheme",
		"file:///etc/passwd":             "unsupported URL scheme",
		"http://93.184.216.34/ca.cer":    "plain HTTP not allowed",
		"https://127.0.0.1/x":            "non-public address 127.0.0.1",
		"https://10.1.2.3/x":             "non-public address 10.1.2.3",
		"https://[::1]/x":                "non-public address ::1",
		"https://[::ffff:192.168.1.1]/x": "non-public address ::ffff:192.168.1.1",
		"https://[fe80::1]/x":            "non-public address fe80::1",
		"https://100.64.0.1/x":           "non-public address 100.64.0.1",
		"https://93.184.216.34/x":        "",
	}
	for u, want := range cases {
		got, err := n.policyViolation(u)
		if err != nil || got != want {
			t.Errorf("%s: got (%q, %v), want %q", u, got, err, want)
		}
	}
	relaxed := &netCfg{ctx: context.Background(), allowHTTP: true, allowPrivateNetwork: true}
	if got, _ := relaxed.policyViolation("http://127.0.0.1/x"); got != "" {
		t.Errorf("relaxed policy still blocks: %q", got)
	}
}

func TestDefaultTransportPinnedIPs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Host, "pin.test") {
			t.Errorf("Host header = %q, want pin.test authority", r.Host)
		}
		_, _ = w.Write([]byte("pinned"))
	}))
	defer srv.Close()
	u := "http://pin.test" + srv.URL[len("http://127.0.0.1"):] + "/x"
	data, err := DefaultTransport(context.Background(), HTTPRequest{
		Method: "GET", URL: u, MaxBytes: 1024, Timeout: 5 * time.Second,
		pinnedIPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	})
	if err != nil || string(data) != "pinned" {
		t.Fatalf("pinned fetch: (%q, %v)", data, err)
	}
}

func TestVerifyUsageErrors(t *testing.T) {
	empty := ""
	bad := "xyz"
	cases := []struct {
		name string
		opts VerifyOptions
		step string
	}{
		{"no token", VerifyOptions{Input: Input{Data: []byte("x")}}, "input"},
		{"no input", VerifyOptions{Token: []byte{0x30, 0x00}}, "input"},
		{"two inputs", VerifyOptions{Token: []byte{0x30, 0x00}, Input: Input{Data: []byte("x"), Digest: []byte{1}}}, "input"},
		{"empty nonce", VerifyOptions{Token: []byte{0x30, 0x00}, Input: Input{Data: []byte{}}, Nonce: &empty}, "input"},
		{"bad nonce", VerifyOptions{Token: []byte{0x30, 0x00}, Input: Input{Data: []byte{}}, Nonce: &bad}, "input"},
		{"ocsp scheme", VerifyOptions{Token: []byte{0x30, 0x00}, Input: Input{Data: []byte{}}, OCSPURL: "file:///x"}, "input"},
		{"offline w/o ca", VerifyOptions{Token: []byte{0x30, 0x00}, Input: Input{Data: []byte{}}, Offline: true}, "input"},
		{"bad ca", VerifyOptions{Token: []byte{0x30, 0x00}, Input: Input{Data: []byte{}}, CA: []byte("junk")}, "trustAnchor"},
	}
	for _, c := range cases {
		r := Verify(context.Background(), c.opts)
		if r.Valid || r.ExitCode != 1 || r.Error == nil || r.Error.Category != "usage" || r.Error.Step != c.step {
			t.Errorf("%s: unexpected result %+v / %+v", c.name, r, r.Error)
		}
	}
}

func TestVerifyCAFetchTransportError(t *testing.T) {
	failing := func(context.Context, HTTPRequest) ([]byte, error) { return nil, errors.New("boom") }
	r := Verify(context.Background(), VerifyOptions{Token: []byte{0x30, 0x00}, Input: Input{Data: []byte{}}, Transport: failing})
	if r.Error == nil || r.Error.Category != "transport" || r.Error.Step != "trustAnchor" || r.ExitCode != 1 {
		t.Fatalf("unexpected: %+v", r.Error)
	}
}

func rejectionResponse(t *testing.T) []byte {
	type statusInfo struct {
		Status int
		Text   []string
		Fail   asn1.BitString
	}
	der, err := asn1.Marshal(struct{ S statusInfo }{statusInfo{2, []string{"bad", "worse"}, asn1.BitString{Bytes: []byte{0x84}, BitLength: 6}}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestStampRejection(t *testing.T) {
	resp := rejectionResponse(t)
	var seen HTTPRequest
	tr := func(_ context.Context, r HTTPRequest) ([]byte, error) { seen = r; return resp, nil }
	r := Stamp(context.Background(), StampOptions{Input: Input{Data: []byte("doc")}, Transport: tr})
	want := "TSA rejected request: status=rejection, failInfo=badAlg,badDataFormat, statusString=bad; worse"
	if r.OK || r.ExitCode != 2 || r.Error == nil || r.Error.Message != want || r.Status == nil || *r.Status != "rejection" {
		t.Fatalf("unexpected: %+v %+v", r, r.Error)
	}
	if seen.Method != "POST" || seen.URL != DefaultTSAURL || seen.ContentType != "application/timestamp-query" || seen.MaxBytes != maxHTTPBytes {
		t.Fatalf("unexpected request: %+v", seen)
	}
	if err := assertStrictDER(seen.Body); err != nil {
		t.Fatalf("request is not DER: %v", err)
	}
}

func TestStampUsageAndTransport(t *testing.T) {
	oversize := func(_ context.Context, r HTTPRequest) ([]byte, error) { return make([]byte, r.MaxBytes+1), nil }
	cases := []struct {
		name     string
		opts     StampOptions
		category string
		step     string
	}{
		{"no input", StampOptions{}, "usage", "input"},
		{"bad hash", StampOptions{Input: Input{Data: []byte{}}, HashAlg: "md5"}, "usage", "input"},
		{"digest len", StampOptions{Input: Input{Digest: []byte{1, 2}}}, "usage", "input"},
		{"url scheme", StampOptions{Input: Input{Data: []byte{}}, TSAURL: "file:///x"}, "usage", "input"},
		{"bad policy", StampOptions{Input: Input{Data: []byte{}}, PolicyOID: "x.y"}, "usage", "input"},
		{"oversize", StampOptions{Input: Input{Data: []byte{}}, Transport: oversize}, "transport", "http"},
		{"stream error", StampOptions{Input: Input{Stream: errReader{}}}, "io", "input"},
	}
	for _, c := range cases {
		r := Stamp(context.Background(), c.opts)
		if r.OK || r.Error == nil || r.Error.Category != c.category || r.Error.Step != c.step {
			t.Errorf("%s: unexpected %+v", c.name, r.Error)
		}
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestStampConcurrent(t *testing.T) {
	resp := rejectionResponse(t)
	tr := func(context.Context, HTTPRequest) ([]byte, error) { return resp, nil }
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := Stamp(context.Background(), StampOptions{Input: Input{Stream: bytes.NewReader([]byte("doc"))}, Transport: tr})
			if r.Error == nil || r.Error.Category != "verification" {
				t.Errorf("unexpected: %+v", r.Error)
			}
		}()
	}
	wg.Wait()
}

func TestDefaultTransportRefusesRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer srv.Close()
	_, err := DefaultTransport(context.Background(), HTTPRequest{Method: "GET", URL: srv.URL, MaxBytes: 10, Timeout: 5 * time.Second})
	var te *TransportError
	if !errors.As(err, &te) || !strings.Contains(te.Msg, "HTTP 302") {
		t.Fatalf("redirect not refused: %v", err)
	}
}

func TestRFC4514(t *testing.T) {
	type atv struct {
		Type  asn1.ObjectIdentifier
		Value string `asn1:"utf8"`
	}
	name := [][]atv{
		{{asn1.ObjectIdentifier{2, 5, 4, 6}, "MD"}},
		{{asn1.ObjectIdentifier{2, 5, 4, 10}, "Fidelir, SRL"}},
		{{asn1.ObjectIdentifier{2, 5, 4, 3}, " Root#1 "}},
	}
	der, err := asn1.Marshal(name)
	if err != nil {
		t.Fatal(err)
	}
	got, err := rfc4514(fixSets(t, der))
	if err != nil {
		t.Fatal(err)
	}
	if want := `CN=\ Root#1\ ,O=Fidelir\, SRL,C=MD`; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

// fixSets re-tags each RDN (encoded by encoding/asn1 as SEQUENCE) as SET.
func fixSets(t *testing.T, der []byte) []byte {
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		t.Fatal(err)
	}
	kids, err := children(outer, "Name")
	if err != nil {
		t.Fatal(err)
	}
	var body []byte
	for _, k := range kids {
		b := append([]byte(nil), k.FullBytes...)
		b[0] = 0x31
		body = append(body, b...)
	}
	return append([]byte{0x30, byte(len(body))}, body...)
}

func TestVerifyResultJSONOrder(t *testing.T) {
	r := newVerifyResult()
	r.Checks.set("structure", true, "a")
	r.Checks.set("cmsSignature", false, "b")
	b, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Index(s, `"structure"`) > strings.Index(s, `"cmsSignature"`) {
		t.Fatalf("checks not in execution order: %s", s)
	}
	var back map[string]any
	if err := json.Unmarshal(b, &back); err != nil || back["warnings"] == nil {
		t.Fatalf("invalid JSON: %v %s", err, s)
	}
}
