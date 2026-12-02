package tsa

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"
)

// StampOptions configures Stamp. Exactly one Input source is required.
type StampOptions struct {
	Input
	HashAlg   string // sha256 (default) | sha384 | sha512
	TSAURL    string // default DefaultTSAURL
	PolicyOID string // default DefaultPolicyOID

	Timeout   time.Duration // default DefaultTimeout
	Transport Transport     // default DefaultTransport
}

type timeStampReq struct {
	Version        int
	MessageImprint struct {
		HashAlgorithm pkix.AlgorithmIdentifier
		HashedMessage []byte
	}
	ReqPolicy asn1.ObjectIdentifier
	Nonce     *big.Int
	CertReq   bool
}

func parseOIDString(s string) (asn1.ObjectIdentifier, error) {
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return nil, errors.New("too few arcs")
	}
	oid := make(asn1.ObjectIdentifier, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || (p != "0" && strings.HasPrefix(p, "0")) {
			return nil, fmt.Errorf("invalid arc %q", p)
		}
		oid[i] = n
	}
	if oid[0] > 2 || (oid[0] < 2 && oid[1] > 39) {
		return nil, errors.New("invalid first arcs")
	}
	return oid, nil
}

func rejectionMessage(status string, r *timeStampResp) string {
	fail := "none"
	if len(r.failInfo) > 0 {
		fail = strings.Join(r.failInfo, ",")
	}
	text := "none"
	if len(r.statusText) > 0 {
		text = strings.Join(r.statusText, "; ")
	}
	return fmt.Sprintf("TSA rejected request: status=%s, failInfo=%s, statusString=%s", status, fail, text)
}

// Stamp requests an RFC 3161 TimeStampToken and returns it in StampResult.TokenDER.
// It never touches the filesystem, never prints, and always returns a structured result.
func Stamp(ctx context.Context, opts StampOptions) *StampResult {
	if ctx == nil {
		ctx = context.Background()
	}
	fail := func(exit int, category, step, msg string, status *string) *StampResult {
		return &StampResult{ExitCode: exit, Status: status, Error: &ErrorInfo{Category: category, Step: step, Message: msg}}
	}
	if opts.Input.count() != 1 {
		return fail(1, "usage", "input", "Specify exactly one of data, stream, or digest", nil)
	}
	alg := opts.HashAlg
	if alg == "" {
		alg = "sha256"
	}
	hs := hashByName(alg)
	if hs == nil || strings.TrimSpace(alg) != alg {
		return fail(1, "usage", "input", fmt.Sprintf("Unsupported hash algorithm: %s (use sha256, sha384, or sha512)", opts.HashAlg), nil)
	}
	if opts.Digest != nil && len(opts.Digest) != hs.h.Size() {
		return fail(1, "usage", "input", fmt.Sprintf("Digest length %d does not match %s (%d bytes)", len(opts.Digest), hs.label, hs.h.Size()), nil)
	}
	tsaURL := opts.TSAURL
	if tsaURL == "" {
		tsaURL = DefaultTSAURL
	}
	if !isHTTPURL(tsaURL) {
		return fail(1, "usage", "input", "Invalid tsaUrl: unsupported URL scheme", nil)
	}
	timeout, err := normalizeTimeout(opts.Timeout)
	if err != nil {
		return fail(1, "usage", "input", err.Error(), nil)
	}
	policy := opts.PolicyOID
	if policy == "" {
		policy = DefaultPolicyOID
	}
	policyOID, err := parseOIDString(policy)
	if err != nil {
		return fail(1, "usage", "input", fmt.Sprintf("Invalid request parameters (policy OID '%s'?): %v", policy, err), nil)
	}

	digest, err := hashInput(opts.Input, hs.h)
	if err != nil {
		return fail(1, "io", "input", "Cannot read input stream: "+err.Error(), nil)
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fail(1, "io", "input", "Cannot generate nonce: "+err.Error(), nil)
	}
	nonce := new(big.Int).SetBytes(rnd[:])
	nonce.SetBit(nonce, 63, 0)
	nonce.SetBit(nonce, 62, 1)
	nonceHex := fmt.Sprintf("%016x", nonce)

	var req timeStampReq
	req.Version = 1
	req.MessageImprint.HashAlgorithm = pkix.AlgorithmIdentifier{Algorithm: hs.oid, Parameters: asn1.NullRawValue}
	req.MessageImprint.HashedMessage = digest
	req.ReqPolicy = policyOID
	req.Nonce = nonce
	req.CertReq = true
	reqDER, err := asn1.Marshal(req)
	if err != nil {
		return fail(1, "usage", "input", fmt.Sprintf("Invalid request parameters (policy OID '%s'?): %v", policy, err), nil)
	}

	n := &netCfg{ctx: ctx, timeout: timeout, transport: opts.Transport}
	respDER, err := n.fetch("POST", tsaURL, maxHTTPBytes, reqDER, "application/timestamp-query")
	if err != nil {
		return fail(1, "transport", "http", "TSA HTTP request failed: "+err.Error(), nil)
	}

	var status *string
	invalid := func(err error) *StampResult {
		var ve *verificationError
		if errors.As(err, &ve) {
			return fail(2, "verification", "response", "Invalid TSA response: "+err.Error(), status)
		}
		return fail(2, "verification", "response", "Malformed TimeStampResp: "+err.Error(), status)
	}
	if err := assertStrictDER(respDER); err != nil {
		return invalid(err)
	}
	resp, err := parseTimeStampResp(respDER)
	if err != nil {
		return fail(2, "verification", "response", "Malformed TimeStampResp: "+err.Error(), nil)
	}
	status = sp(pkiStatusName(resp.status))
	if resp.status != 0 && resp.status != 1 {
		return fail(2, "verification", "response", rejectionMessage(*status, resp), status)
	}
	pt, err := parseToken(respDER)
	if err != nil {
		return invalid(err)
	}
	signer, err := findSigner(pt)
	if err == nil {
		err = verifyCMSSignature(pt, signer)
	}
	if err != nil {
		return invalid(err)
	}
	tst := pt.tst
	if tst.nonce == nil || tst.nonce.Cmp(nonce) != 0 {
		got := "none"
		if tst.nonce != nil {
			got = intHex(tst.nonce)
		}
		return invalid(vErr("Nonce mismatch: expected=%s got=%s", nonceHex, got))
	}
	if tst.policy.String() != policyOID.String() {
		return invalid(vErr("Policy mismatch: expected=%s got=%s", policy, tst.policy))
	}
	if !tst.imprintAlg.Equal(hs.oid) || subtle.ConstantTimeCompare(tst.hashedMessage, digest) != 1 {
		return invalid(vErr("messageImprint mismatch in TSA response"))
	}

	return &StampResult{
		OK:            true,
		ExitCode:      0,
		Status:        status,
		Policy:        sp(tst.policy.String()),
		HashAlgorithm: sp(hs.label),
		Imprint:       sp(hex.EncodeToString(digest)),
		Nonce:         sp(nonceHex),
		Serial:        sp(intHex(tst.serial)),
		GenTime:       sp(fmtMillis(tst.genTime)),
		Accuracy:      sp(formatAccuracy(tst.accuracy)),
		TokenSize:     len(pt.tokenDER),
		TokenDER:      pt.tokenDER,
	}
}
