package tsa

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// VerifyOptions configures Verify. Token and exactly one Input source are required.
type VerifyOptions struct {
	Token []byte // DER TimeStampToken or TimeStampResp
	Input
	Nonce     *string // expected nonce (hex); nil = unchecked, "" is a usage error
	PolicyOID string  // default DefaultPolicyOID

	CA         []byte // trust anchor (DER/PEM); nil = fetch and SPKI-pin the Fidelir Root CA
	OCSPURL    string // override (http/https)
	CRLURL     string // override (http/https)
	OfflineCRL []byte // revocation from this CRL; AIA fetching disabled
	Offline    bool   // no network at all; requires CA and OfflineCRL

	AllowHTTP           bool // allow plain-HTTP certificate-embedded URLs
	AllowPrivateNetwork bool // allow non-public certificate-embedded URLs

	Timeout   time.Duration // per HTTP request; default DefaultTimeout
	Transport Transport     // default DefaultTransport
}

var nonceRE = regexp.MustCompile(`^(?:0[xX])?[0-9a-fA-F]{1,256}$`)

type sigAlg struct {
	family string // rsa | ec
	hash   crypto.Hash
	bound  bool
}

func sigAlgByOID(oid asn1.ObjectIdentifier) *sigAlg {
	switch {
	case oid.Equal(oidRSAEncryption):
		return &sigAlg{"rsa", 0, false}
	case oid.Equal(oidRSAWithSHA256):
		return &sigAlg{"rsa", crypto.SHA256, true}
	case oid.Equal(oidRSAWithSHA384):
		return &sigAlg{"rsa", crypto.SHA384, true}
	case oid.Equal(oidRSAWithSHA512):
		return &sigAlg{"rsa", crypto.SHA512, true}
	case oid.Equal(oidECDSAWithSHA256):
		return &sigAlg{"ec", crypto.SHA256, true}
	case oid.Equal(oidECDSAWithSHA384):
		return &sigAlg{"ec", crypto.SHA384, true}
	case oid.Equal(oidECDSAWithSHA512):
		return &sigAlg{"ec", crypto.SHA512, true}
	}
	return nil
}

var allowedX509SigAlgs = map[x509.SignatureAlgorithm]bool{
	x509.SHA256WithRSA: true, x509.SHA384WithRSA: true, x509.SHA512WithRSA: true,
	x509.ECDSAWithSHA256: true, x509.ECDSAWithSHA384: true, x509.ECDSAWithSHA512: true,
}

func verifyRaw(pub crypto.PublicKey, family string, h crypto.Hash, data, sig []byte) bool {
	digest := digestOf(h, data)
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return family == "rsa" && rsa.VerifyPKCS1v15(k, h, digest, sig) == nil
	case *ecdsa.PublicKey:
		return family == "ec" && ecdsa.VerifyASN1(k, digest, sig)
	}
	return false
}

// issuedBy: byte-exact name match and a SHA-256/384/512 RSA/ECDSA signature by the parent key.
func issuedBy(child, parent *x509.Certificate) bool {
	if !bytes.Equal(child.RawIssuer, parent.RawSubject) || !allowedX509SigAlgs[child.SignatureAlgorithm] {
		return false
	}
	return parent.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature) == nil
}

func hasExt(c *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, e := range c.Extensions {
		if e.Id.Equal(oid) {
			return true
		}
	}
	return false
}

func validAt(c *x509.Certificate, t time.Time) bool {
	return !t.Before(c.NotBefore) && !t.After(c.NotAfter)
}

func parseCertAuto(raw []byte) (*x509.Certificate, error) {
	if bytes.Contains(raw, []byte("-----BEGIN CERTIFICATE-----")) {
		block, _ := pem.Decode(raw[bytes.Index(raw, []byte("-----BEGIN CERTIFICATE-----")):])
		if block == nil {
			return nil, errors.New("invalid PEM certificate")
		}
		return x509.ParseCertificate(block.Bytes)
	}
	return x509.ParseCertificate(raw)
}

// ── Steps 1/2: structure, signer, CMS signature (shared with Stamp) ─────────

type parsedToken struct {
	tokenDER []byte
	si       *signerInfo
	tstDER   []byte
	tst      *tstInfo
	certs    []*x509.Certificate
}

// parseToken is the structure step: strict DER, TimeStampResp unwrapping, SignedData/TSTInfo shape, canonical genTime.
func parseToken(raw []byte) (*parsedToken, error) {
	if err := assertStrictDER(raw); err != nil {
		return nil, err
	}
	top, err := parseOne(raw, "Token")
	if err != nil {
		return nil, err
	}
	if !isUniv(top, asn1.TagSequence) || !top.IsCompound {
		return nil, vErr("Token is not a DER SEQUENCE")
	}
	tokenDER := raw
	kids, err := children(top, "Token")
	if err != nil {
		return nil, err
	}
	if len(kids) > 0 && isUniv(kids[0], asn1.TagSequence) {
		resp, err := parseTimeStampResp(raw)
		if err != nil {
			return nil, err
		}
		if resp.status != 0 && resp.status != 1 {
			return nil, vErr("TimeStampResp status is not granted (%s)", pkiStatusName(resp.status))
		}
		if resp.token == nil {
			return nil, vErr("TimeStampResp contains no timeStampToken")
		}
		tokenDER = resp.token
	}
	sd, err := parseSignedData(tokenDER)
	if err != nil {
		return nil, err
	}
	if !sd.eContentType.Equal(oidTSTInfo) {
		return nil, vErr("encapContentInfo is not id-ct-TSTInfo (%s)", sd.eContentType)
	}
	if sd.eContent == nil {
		return nil, vErr("encapContentInfo has no eContent")
	}
	if err := assertStrictDER(sd.eContent); err != nil {
		return nil, err
	}
	tst, err := parseTSTInfo(sd.eContent)
	if err != nil {
		return nil, err
	}
	if tst.version != 1 {
		return nil, vErr("TSTInfo.version must be v1, got %d", tst.version)
	}
	if len(sd.signerInfos) != 1 {
		return nil, vErr("Expected 1 SignerInfo, got %d", len(sd.signerInfos))
	}
	si, err := parseSignerInfo(sd.signerInfos[0])
	if err != nil {
		return nil, err
	}
	if si.signedAttrs != nil {
		if err := assertStrictDER(si.signedAttrs); err != nil {
			return nil, err
		}
	}
	pt := &parsedToken{tokenDER: append([]byte(nil), tokenDER...), si: si, tstDER: sd.eContent, tst: tst}
	for _, c := range sd.certificates {
		cert, err := x509.ParseCertificate(c)
		if err != nil {
			return nil, vErr("Malformed embedded certificate: %v", err)
		}
		pt.certs = append(pt.certs, cert)
	}
	return pt, nil
}

func findSigner(pt *parsedToken) (*x509.Certificate, error) {
	if len(pt.certs) == 0 {
		return nil, vErr("SignedData contains no embedded certificates")
	}
	if pt.si.sidSerial != nil {
		for _, c := range pt.certs {
			if c.SerialNumber.Cmp(pt.si.sidSerial) == 0 && bytes.Equal(c.RawIssuer, pt.si.sidIssuer) {
				return c, nil
			}
		}
		return nil, vErr("TSU signer certificate (serial=%s) not found in token", intHex(pt.si.sidSerial))
	}
	for _, c := range pt.certs {
		if len(c.SubjectKeyId) > 0 && subtle.ConstantTimeCompare(c.SubjectKeyId, pt.si.sidSKI) == 1 {
			return c, nil
		}
	}
	return nil, vErr("TSU signer certificate matching SKI not found in token")
}

func checkSignerKey(pub crypto.PublicKey, family string) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if family != "rsa" {
			return vErr("signatureAlgorithm requires an EC key but the signer key is not EC")
		}
		if bits := k.N.BitLen(); bits < minRSABits || bits > maxRSABits {
			return vErr("RSA key size %d outside %d-%d", bits, minRSABits, maxRSABits)
		}
	case *ecdsa.PublicKey:
		if family != "ec" {
			return vErr("signatureAlgorithm requires an RSA key but the signer key is not RSA")
		}
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() && k.Curve != elliptic.P521() {
			return vErr("Unsupported EC curve %s", k.Curve.Params().Name)
		}
	default:
		return vErr("Unsupported signer public key type %T", pub)
	}
	return nil
}

func verifyESS(value asn1.RawValue, signer *x509.Certificate, certs []*x509.Certificate) error {
	scv2, err := seqOf(value, "SigningCertificateV2")
	if err != nil || len(scv2) < 1 {
		return vErr("Malformed SigningCertificateV2")
	}
	entries, err := seqOf(scv2[0], "SigningCertificateV2.certs")
	if err != nil {
		return vErr("Malformed SigningCertificateV2: %v", err)
	}
	if len(entries) == 0 {
		return vErr("SigningCertificateV2 contains no ESSCertIDv2 entries")
	}
	for idx, e := range entries {
		ess, err := seqOf(e, "ESSCertIDv2")
		if err != nil || len(ess) == 0 {
			return vErr("Malformed ESSCertIDv2 entry")
		}
		k := 0
		hs := &hashSpecs[0]
		if isUniv(ess[0], asn1.TagSequence) {
			alg, err := algOID(ess[0], "ESSCertIDv2.hashAlgorithm")
			if err != nil {
				return err
			}
			if hs = hashByOID(alg); hs == nil {
				return vErr("Disallowed ESSCertIDv2 hash algorithm OID: %s", alg)
			}
			k++
		}
		if k >= len(ess) {
			return vErr("Malformed ESSCertIDv2 entry")
		}
		certHash, err := asOctets(ess[k], "ESSCertIDv2.certHash")
		if err != nil {
			return err
		}
		k++
		if len(certHash) != hs.h.Size() {
			return vErr("ESSCertIDv2 certHash length does not match its hash algorithm")
		}
		var issuerSerial []asn1.RawValue
		if k < len(ess) {
			if issuerSerial, err = seqOf(ess[k], "ESSCertIDv2.issuerSerial"); err != nil {
				return err
			}
			k++
		}
		if k != len(ess) {
			return vErr("Malformed ESSCertIDv2 entry")
		}
		if idx == 0 {
			if subtle.ConstantTimeCompare(digestOf(hs.h, signer.Raw), certHash) != 1 {
				return vErr("ESSCertIDv2 certificate hash does not match TSU certificate")
			}
			if issuerSerial != nil && !issuerSerialMatches(issuerSerial, signer) {
				return vErr("ESSCertIDv2 issuerSerial does not match TSU certificate")
			}
			continue
		}
		matched := false
		for _, c := range certs {
			if subtle.ConstantTimeCompare(digestOf(hs.h, c.Raw), certHash) == 1 {
				matched = true
				break
			}
		}
		if !matched {
			return vErr("ESSCertIDv2 entry does not match any embedded certificate")
		}
	}
	return nil
}

func issuerSerialMatches(is []asn1.RawValue, signer *x509.Certificate) bool {
	if len(is) != 2 {
		return false
	}
	gns, err := seqOf(is[0], "IssuerSerial.issuer")
	if err != nil || len(gns) != 1 || !isCtx(gns[0], 4) || !gns[0].IsCompound {
		return false
	}
	inner, err := children(gns[0], "directoryName")
	if err != nil || len(inner) != 1 || !bytes.Equal(inner[0].FullBytes, signer.RawIssuer) {
		return false
	}
	serial, err := asInt(is[1], "IssuerSerial.serialNumber")
	return err == nil && serial.Cmp(signer.SerialNumber) == 0
}

func verifyCMSSignature(pt *parsedToken, signer *x509.Certificate) error {
	si := pt.si
	hs := hashByOID(si.digestAlg)
	if hs == nil {
		return vErr("Disallowed CMS digest algorithm OID: %s", si.digestAlg)
	}
	alg := sigAlgByOID(si.sigAlg)
	if alg == nil {
		return vErr("Disallowed CMS signature algorithm OID: %s", si.sigAlg)
	}
	if alg.bound && alg.hash != hs.h {
		return vErr("CMS digestAlgorithm (%s) mismatches signatureAlgorithm", hs.name)
	}
	if err := checkSignerKey(signer.PublicKey, alg.family); err != nil {
		return err
	}
	if si.signedAttrs == nil || len(si.attrs) == 0 {
		return vErr("CMS SignerInfo missing required signedAttrs")
	}
	pick := func(oid asn1.ObjectIdentifier, label string) (asn1.RawValue, error) {
		var found []cmsAttr
		for _, a := range si.attrs {
			if a.typ.Equal(oid) {
				found = append(found, a)
			}
		}
		if len(found) != 1 || len(found[0].values) != 1 {
			return asn1.RawValue{}, vErr("CMS signedAttrs must contain exactly one single-valued %s attribute", label)
		}
		return found[0].values[0], nil
	}
	ct, err := pick(oidContentType, "content-type")
	if err != nil {
		return err
	}
	md, err := pick(oidMessageDigest, "message-digest")
	if err != nil {
		return err
	}
	scv2, err := pick(oidSigningCertV2, "SigningCertificateV2")
	if err != nil {
		return err
	}
	if ctOID, err := asOID(ct, "content-type"); err != nil || !ctOID.Equal(oidTSTInfo) {
		return vErr("Signed content-type attribute is not id-ct-TSTInfo")
	}
	mdVal, err := asOctets(md, "message-digest")
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(mdVal, digestOf(hs.h, pt.tstDER)) != 1 {
		return vErr("CMS message-digest does not match TSTInfo DER")
	}
	if err := verifyESS(scv2, signer, pt.certs); err != nil {
		return err
	}
	if !verifyRaw(signer.PublicKey, alg.family, hs.h, si.signedAttrs, si.signature) {
		return vErr("Cryptographic signature verification failed")
	}
	return nil
}

// ── Step 5: TSU profile ─────────────────────────────────────────────────────

func checkTSUProfile(tsu *x509.Certificate, genTime time.Time) error {
	if tsu.BasicConstraintsValid && tsu.IsCA {
		return vErr("TSU certificate has BasicConstraints CA=TRUE")
	}
	if hasExt(tsu, oidExtKeyUsage) && tsu.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		return vErr("TSU KeyUsage lacks digitalSignature/contentCommitment")
	}
	var eku *pkix.Extension
	for i := range tsu.Extensions {
		if tsu.Extensions[i].Id.Equal(oidExtEKU) {
			eku = &tsu.Extensions[i]
		}
	}
	if eku == nil {
		return vErr("TSU certificate missing ExtendedKeyUsage")
	}
	if !eku.Critical {
		return vErr("TSU ExtendedKeyUsage is not marked critical")
	}
	var purposes []asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(eku.Value, &purposes); err != nil || len(purposes) != 1 || !purposes[0].Equal(oidEKUTimeStamping) {
		return vErr("TSU ExtendedKeyUsage must contain ONLY id-kp-timeStamping")
	}
	if !validAt(tsu, genTime) {
		return vErr("genTime %s outside TSU validity [%s, %s]", fmtMillis(genTime), fmtSeconds(tsu.NotBefore), fmtSeconds(tsu.NotAfter))
	}
	return nil
}

// ── Step 6: depth-first chain building with bounded AIA caIssuers fetching ──

func parseCertBundle(raw []byte) ([]*x509.Certificate, error) {
	if bytes.Contains(raw, []byte("-----BEGIN CERTIFICATE-----")) {
		var out []*x509.Certificate
		rest := raw
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type == "CERTIFICATE" {
				c, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					return nil, err
				}
				out = append(out, c)
			}
		}
		return out, nil
	}
	c, certErr := x509.ParseCertificate(raw)
	if certErr == nil {
		return []*x509.Certificate{c}, nil
	}
	sd, err := parseSignedData(raw)
	if err != nil {
		return nil, certErr
	}
	var out []*x509.Certificate
	for _, d := range sd.certificates {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// policySkip returns (true, nil) when the certificate-embedded URL is blocked (warning recorded);
// otherwise (false, validated addresses to pin for the fetch).
func (n *netCfg) policySkip(kind, u string, warnings *[]string) (bool, []netip.Addr, error) {
	reason, addrs, err := n.policyCheck(u)
	if err != nil {
		return false, nil, err
	}
	if reason == "" {
		return false, addrs, nil
	}
	*warnings = append(*warnings, fmt.Sprintf("Skipped %s URL %s: %s", kind, u, reason))
	return true, nil, nil
}

func verifyChain(tsu *x509.Certificate, embedded []*x509.Certificate, root *x509.Certificate, genTime time.Time,
	allowAIA bool, n *netCfg, warnings *[]string) (*x509.Certificate, int, error) {
	if !root.BasicConstraintsValid {
		return nil, 0, vErr("Trust anchor missing BasicConstraints")
	}
	if !root.IsCA {
		return nil, 0, vErr("Trust anchor BasicConstraints CA is FALSE")
	}
	if hasExt(root, oidExtKeyUsage) && root.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, 0, vErr("Trust anchor KeyUsage missing keyCertSign")
	}
	if !validAt(root, genTime) {
		return nil, 0, vErr("genTime outside Root CA validity window")
	}
	if !issuedBy(root, root) {
		return nil, 0, vErr("Root CA self-signature invalid")
	}
	rootPathLen := -1
	if root.MaxPathLen > 0 || root.MaxPathLenZero {
		rootPathLen = root.MaxPathLen
	}

	var pool []*x509.Certificate
	known := map[string]bool{string(tsu.Raw): true, string(root.Raw): true}
	for _, c := range embedded {
		if !known[string(c.Raw)] {
			known[string(c.Raw)] = true
			pool = append(pool, c)
		}
	}
	budget := maxAIAFetches
	var transportFail error
	fetched := map[string]bool{}

	fetchAIA := func(cur *x509.Certificate) (bool, error) {
		added := false
		for _, u := range cur.IssuingCertificateURL {
			if fetched[u] {
				continue
			}
			fetched[u] = true
			skip, addrs, err := n.policySkip("AIA caIssuers", u, warnings)
			if err != nil {
				transportFail = err
				continue
			}
			if skip {
				continue
			}
			if budget <= 0 {
				break
			}
			budget--
			raw, err := n.fetchPinned("GET", u, maxHTTPBytes, nil, "", addrs)
			if err != nil {
				transportFail = err
				continue
			}
			bundle, err := parseCertBundle(raw)
			if err != nil {
				*warnings = append(*warnings, fmt.Sprintf("Ignored unusable AIA caIssuers response (%s): %v", u, err))
				continue
			}
			fresh := false
			for _, c := range bundle {
				if !known[string(c.Raw)] {
					known[string(c.Raw)] = true
					pool = append(pool, c)
					fresh = true
				}
			}
			if fresh {
				*warnings = append(*warnings, fmt.Sprintf("Fetched missing intermediate CA via AIA caIssuers (%s)", u))
				added = true
			}
		}
		return added, nil
	}

	acceptable := func(child, cand *x509.Certificate, caBelow int) bool {
		if !issuedBy(child, cand) || !cand.BasicConstraintsValid || !cand.IsCA {
			return false
		}
		if (cand.MaxPathLen > 0 || cand.MaxPathLenZero) && caBelow > cand.MaxPathLen {
			return false
		}
		if hasExt(cand, oidExtKeyUsage) && cand.KeyUsage&x509.KeyUsageCertSign == 0 {
			return false
		}
		return validAt(cand, genTime)
	}

	var dfs func(cur *x509.Certificate, chain []*x509.Certificate, inChain map[string]bool) []*x509.Certificate
	dfs = func(cur *x509.Certificate, chain []*x509.Certificate, inChain map[string]bool) []*x509.Certificate {
		intermediates := len(chain) - 1
		if issuedBy(cur, root) && (rootPathLen < 0 || intermediates <= rootPathLen) {
			return append(append([]*x509.Certificate(nil), chain...), root)
		}
		if intermediates >= maxChainIntermediates {
			return nil
		}
		tried := map[string]bool{}
		for {
			snapshot := append([]*x509.Certificate(nil), pool...)
			for _, cand := range snapshot {
				k := string(cand.Raw)
				if tried[k] || inChain[k] || !bytes.Equal(cand.RawSubject, cur.RawIssuer) {
					continue
				}
				tried[k] = true
				if !acceptable(cur, cand, intermediates) {
					continue
				}
				next := map[string]bool{k: true}
				for x := range inChain {
					next[x] = true
				}
				if found := dfs(cand, append(append([]*x509.Certificate(nil), chain...), cand), next); found != nil {
					return found
				}
			}
			if !allowAIA {
				return nil
			}
			if added, _ := fetchAIA(cur); !added {
				return nil
			}
		}
	}

	chain := dfs(tsu, []*x509.Certificate{tsu}, map[string]bool{string(tsu.Raw): true})
	if chain == nil {
		if transportFail != nil {
			return nil, 0, transportErr("Cannot build X.509 chain: AIA caIssuers fetch failed: %v", transportFail)
		}
		return nil, 0, vErr("Cannot build verified X.509 chain from TSU certificate to trust anchor")
	}
	return chain[1], len(chain), nil
}

// ── Step 7a: OCSP (RFC 6960) ────────────────────────────────────────────────

type ocspCertID struct {
	HashAlgorithm  pkix.AlgorithmIdentifier
	IssuerNameHash []byte
	IssuerKeyHash  []byte
	SerialNumber   *big.Int
}

type ocspRequest struct {
	TBSRequest struct {
		RequestList []struct{ ReqCert ocspCertID }
	}
}

type ocspResponse struct {
	Status        asn1.Enumerated
	ResponseBytes struct {
		ResponseType asn1.ObjectIdentifier
		Response     []byte
	} `asn1:"explicit,tag:0,optional"`
}

type ocspBasicResponse struct {
	TBSResponseData    asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
	Certs              []asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

type ocspResponseData struct {
	Version     int `asn1:"optional,explicit,default:0,tag:0"`
	ResponderID asn1.RawValue
	ProducedAt  time.Time `asn1:"generalized"`
	Responses   []ocspSingleResponse
}

type ocspSingleResponse struct {
	CertID     ocspCertID
	CertStatus asn1.RawValue
	ThisUpdate time.Time `asn1:"generalized"`
	NextUpdate time.Time `asn1:"explicit,tag:0,optional,generalized"`
}

var ocspStatusNames = map[asn1.Enumerated]string{1: "MALFORMED_REQUEST", 2: "INTERNAL_ERROR", 3: "TRY_LATER", 5: "SIG_REQUIRED", 6: "UNAUTHORIZED"}

func spkiBits(c *x509.Certificate) []byte {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil {
		return nil
	}
	return spki.PublicKey.RightAlign()
}

func matchesResponderID(c *x509.Certificate, rid asn1.RawValue) bool {
	if rid.Class != asn1.ClassContextSpecific {
		return false
	}
	switch rid.Tag {
	case 1:
		return bytes.Equal(rid.Bytes, c.RawSubject)
	case 2:
		var keyHash []byte
		if _, err := asn1.Unmarshal(rid.Bytes, &keyHash); err != nil {
			return false
		}
		h := sha1.Sum(spkiBits(c))
		return subtle.ConstantTimeCompare(h[:], keyHash) == 1
	}
	return false
}

func resolveOCSPSigner(rid asn1.RawValue, embedded []asn1.RawValue, issuer *x509.Certificate, now time.Time) (*x509.Certificate, error) {
	if matchesResponderID(issuer, rid) {
		return issuer, nil
	}
	for _, raw := range embedded {
		cand, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil || !matchesResponderID(cand, rid) {
			continue
		}
		if !issuedBy(cand, issuer) {
			return nil, vErr("OCSP responder certificate is not issued by the TSU issuer")
		}
		if !validAt(cand, now) {
			return nil, vErr("OCSP responder certificate expired or not yet valid")
		}
		if hasExt(cand, oidExtKeyUsage) && cand.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			return nil, vErr("OCSP responder certificate missing digitalSignature KeyUsage")
		}
		if !hasExt(cand, oidExtEKU) {
			return nil, vErr("OCSP responder certificate missing ExtendedKeyUsage")
		}
		ok := false
		for _, e := range cand.ExtKeyUsage {
			if e == x509.ExtKeyUsageOCSPSigning {
				ok = true
			}
		}
		if !ok {
			return nil, vErr("OCSP responder certificate missing id-kp-OCSPSigning EKU")
		}
		if !hasExt(cand, oidOCSPNoCheck) {
			return nil, vErr("OCSP responder certificate missing id-pkix-ocsp-nocheck extension")
		}
		return cand, nil
	}
	return nil, vErr("No valid OCSP responder certificate matching ResponderID")
}

func checkOCSP(tsu, issuer *x509.Certificate, u string, n *netCfg, addrs []netip.Addr) (*RevocationInfo, error) {
	nameHash := sha1.Sum(issuer.RawSubject)
	keyHash := sha1.Sum(spkiBits(issuer))
	var req ocspRequest
	req.TBSRequest.RequestList = []struct{ ReqCert ocspCertID }{{ocspCertID{
		HashAlgorithm:  pkix.AlgorithmIdentifier{Algorithm: oidSHA1, Parameters: asn1.NullRawValue},
		IssuerNameHash: nameHash[:], IssuerKeyHash: keyHash[:], SerialNumber: tsu.SerialNumber,
	}}}
	reqDER, err := asn1.Marshal(req)
	if err != nil {
		return nil, vErr("encode OCSPRequest: %v", err)
	}
	body, err := n.fetchPinned("POST", u, maxHTTPBytes, reqDER, "application/ocsp-request", addrs)
	if err != nil {
		return nil, err
	}
	var resp ocspResponse
	if rest, err := asn1.Unmarshal(body, &resp); err != nil || len(rest) != 0 {
		return nil, vErr("Malformed OCSPResponse DER: %v", err)
	}
	if resp.Status != 0 {
		name, ok := ocspStatusNames[resp.Status]
		if !ok {
			name = fmt.Sprintf("status(%d)", resp.Status)
		}
		return nil, vErr("OCSP responder returned non-successful status: %s", name)
	}
	if !resp.ResponseBytes.ResponseType.Equal(oidOCSPBasic) {
		return nil, vErr("Unsupported OCSP responseType %s", resp.ResponseBytes.ResponseType)
	}
	var basic ocspBasicResponse
	if _, err := asn1.Unmarshal(resp.ResponseBytes.Response, &basic); err != nil {
		return nil, vErr("Malformed BasicOCSPResponse: %v", err)
	}
	var rd ocspResponseData
	if _, err := asn1.Unmarshal(basic.TBSResponseData.FullBytes, &rd); err != nil {
		return nil, vErr("Malformed OCSP ResponseData: %v", err)
	}
	now := time.Now().UTC()
	signer, err := resolveOCSPSigner(rd.ResponderID, basic.Certs, issuer, now)
	if err != nil {
		return nil, err
	}
	alg := sigAlgByOID(basic.SignatureAlgorithm.Algorithm)
	if alg == nil || !alg.bound {
		return nil, vErr("Disallowed OCSP signature hash algorithm: %s", basic.SignatureAlgorithm.Algorithm)
	}
	if !verifyRaw(signer.PublicKey, alg.family, alg.hash, basic.TBSResponseData.FullBytes, basic.Signature.RightAlign()) {
		return nil, vErr("Cryptographic signature verification failed")
	}
	if len(rd.Responses) != 1 {
		return nil, vErr("OCSP response must contain exactly one SingleResponse, got %d", len(rd.Responses))
	}
	sr := rd.Responses[0]
	if !sr.CertID.HashAlgorithm.Algorithm.Equal(oidSHA1) ||
		subtle.ConstantTimeCompare(sr.CertID.IssuerNameHash, nameHash[:]) != 1 ||
		subtle.ConstantTimeCompare(sr.CertID.IssuerKeyHash, keyHash[:]) != 1 ||
		sr.CertID.SerialNumber.Cmp(tsu.SerialNumber) != 0 {
		return nil, vErr("OCSP response CertID does not match TSU certificate and issuer")
	}
	if sr.ThisUpdate.After(now.Add(clockSkew)) {
		return nil, vErr("OCSP thisUpdate missing or in the future")
	}
	if sr.NextUpdate.IsZero() {
		return nil, vErr("OCSP response missing mandatory nextUpdate")
	}
	if now.Add(-clockSkew).After(sr.NextUpdate) {
		return nil, vErr("OCSP response expired at %s", fmtSeconds(sr.NextUpdate))
	}
	if sr.CertStatus.Class != asn1.ClassContextSpecific || sr.CertStatus.Tag > 2 {
		return nil, vErr("Unrecognized OCSP certStatus")
	}
	switch sr.CertStatus.Tag {
	case 1:
		return nil, vErr("TSU certificate is REVOKED via OCSP")
	case 2:
		return nil, vErr("OCSP responder returned UNKNOWN status for TSU certificate")
	}
	return &RevocationInfo{Method: "ocsp", Status: "good", Source: u,
		ThisUpdate: fmtSeconds(sr.ThisUpdate), NextUpdate: fmtSeconds(sr.NextUpdate)}, nil
}

// ── Step 7b: CRL ────────────────────────────────────────────────────────────

type asn1IDP struct {
	DistributionPoint          asn1.RawValue  `asn1:"optional,tag:0"`
	OnlyContainsUserCerts      bool           `asn1:"optional,tag:1"`
	OnlyContainsCACerts        bool           `asn1:"optional,tag:2"`
	OnlySomeReasons            asn1.BitString `asn1:"optional,tag:3"`
	IndirectCRL                bool           `asn1:"optional,tag:4"`
	OnlyContainsAttributeCerts bool           `asn1:"optional,tag:5"`
}

func checkCRL(tsu, issuer *x509.Certificate, raw []byte, source string, fallback bool) (*RevocationInfo, error) {
	der := raw
	if i := bytes.Index(raw, []byte("-----BEGIN X509 CRL-----")); i >= 0 {
		if block, _ := pem.Decode(raw[i:]); block != nil {
			der = block.Bytes
		}
	}
	rl, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, vErr("Malformed CRL (%s): %v", source, err)
	}
	if !bytes.Equal(rl.RawIssuer, issuer.RawSubject) {
		return nil, vErr("CRL issuer does not match TSU issuer subject")
	}
	if hasExt(issuer, oidExtKeyUsage) && issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return nil, vErr("TSU issuer certificate missing cRLSign KeyUsage")
	}
	if !allowedX509SigAlgs[rl.SignatureAlgorithm] {
		return nil, vErr("Disallowed CRL signature hash algorithm: %s", rl.SignatureAlgorithm)
	}
	if err := issuer.CheckSignature(rl.SignatureAlgorithm, rl.RawTBSRevocationList, rl.Signature); err != nil {
		return nil, vErr("CRL signature is NOT valid under issuer CA")
	}
	for _, ext := range rl.Extensions {
		if ext.Id.Equal(oidExtDeltaCRL) {
			return nil, vErr("Delta CRL is not accepted as a full revocation list")
		}
		if ext.Id.Equal(oidExtIDP) {
			var idp asn1IDP
			if _, err := asn1.Unmarshal(ext.Value, &idp); err != nil {
				return nil, vErr("Malformed IssuingDistributionPoint extension: %v", err)
			}
			if len(idp.DistributionPoint.FullBytes) > 0 || idp.IndirectCRL || idp.OnlyContainsCACerts ||
				idp.OnlyContainsAttributeCerts || idp.OnlySomeReasons.BitLength > 0 {
				return nil, vErr("CRL IssuingDistributionPoint restricts scope (partitioned/indirect/CA-only/reason-subset)")
			}
		}
	}
	now := time.Now().UTC()
	if rl.ThisUpdate.After(now.Add(clockSkew)) {
		return nil, vErr("CRL thisUpdate is in the future")
	}
	if rl.NextUpdate.IsZero() {
		return nil, vErr("CRL missing mandatory nextUpdate")
	}
	if now.Add(-clockSkew).After(rl.NextUpdate) {
		return nil, vErr("CRL expired at %s", fmtSeconds(rl.NextUpdate))
	}
	for _, e := range rl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(tsu.SerialNumber) == 0 {
			return nil, vErr("TSU certificate is REVOKED in CRL (at %s)", fmtSeconds(e.RevocationTime))
		}
	}
	return &RevocationInfo{Method: "crl", Status: "good", Source: source,
		ThisUpdate: fmtSeconds(rl.ThisUpdate), NextUpdate: fmtSeconds(rl.NextUpdate), FallbackUsed: fallback}, nil
}

// selectURL: override -> first certificate-embedded URL (subject to network policy) -> default.
// Returns the URL and the policy-validated addresses to pin (nil for caller-configured or
// default URLs, which are trusted configuration).
func (n *netCfg) selectURL(override string, embedded []string, kind, def string, warnings *[]string) (string, []netip.Addr, error) {
	if override != "" {
		return override, nil, nil
	}
	if len(embedded) > 0 {
		skip, addrs, err := n.policySkip(kind, embedded[0], warnings)
		if err != nil {
			return "", nil, err
		}
		if !skip {
			return embedded[0], addrs, nil
		}
	}
	return def, nil, nil
}

func normalizeTimeout(t time.Duration) (time.Duration, error) {
	if t == 0 {
		return DefaultTimeout, nil
	}
	if t < 0 || t > maxTimeout {
		return 0, fmt.Errorf("timeout must be positive and at most %s", maxTimeout)
	}
	return t, nil
}

// ── VERIFY (public API) ─────────────────────────────────────────────────────

// Verify verifies an RFC 3161 TimeStampToken entirely in memory across all 7 mandatory checks.
// It never touches the filesystem, never prints, and always returns a structured result.
func Verify(ctx context.Context, opts VerifyOptions) *VerifyResult {
	if ctx == nil {
		ctx = context.Background()
	}
	res := newVerifyResult()
	fail := func(exit int, category, step, msg string) *VerifyResult {
		res.Valid = false
		res.ExitCode = exit
		if isCheckStep(step) {
			res.Checks.set(step, false, msg)
		}
		res.Error = &ErrorInfo{Category: category, Step: step, Message: msg}
		return res
	}

	if opts.Token == nil {
		return fail(1, "usage", "input", "token is required")
	}
	if opts.Input.count() != 1 {
		return fail(1, "usage", "input", "Specify exactly one of data, stream, or digest")
	}
	var expectedNonce *big.Int
	if opts.Nonce != nil {
		if !nonceRE.MatchString(*opts.Nonce) {
			return fail(1, "usage", "input", fmt.Sprintf("Invalid nonce hex: %q", *opts.Nonce))
		}
		s := *opts.Nonce
		if len(s) > 1 && (s[:2] == "0x" || s[:2] == "0X") {
			s = s[2:]
		}
		expectedNonce, _ = new(big.Int).SetString(s, 16)
	}
	for _, p := range [][2]string{{"ocspUrl", opts.OCSPURL}, {"crlUrl", opts.CRLURL}} {
		if p[1] != "" && !isHTTPURL(p[1]) {
			return fail(1, "usage", "input", fmt.Sprintf("Invalid %s: unsupported URL scheme", p[0]))
		}
	}
	if opts.Offline && (opts.CA == nil || opts.OfflineCRL == nil) {
		return fail(1, "usage", "input", "Offline mode requires ca and offlineCrl")
	}
	timeout, err := normalizeTimeout(opts.Timeout)
	if err != nil {
		return fail(1, "usage", "input", err.Error())
	}
	policy := opts.PolicyOID
	if policy == "" {
		policy = DefaultPolicyOID
	}
	n := &netCfg{ctx: ctx, allowHTTP: opts.AllowHTTP, allowPrivateNetwork: opts.AllowPrivateNetwork, timeout: timeout, transport: opts.Transport}

	var root *x509.Certificate
	if opts.CA != nil {
		if root, err = parseCertAuto(opts.CA); err != nil {
			return fail(1, "usage", "trustAnchor", "Cannot parse Root CA certificate: "+err.Error())
		}
	} else {
		raw, err := n.fetch("GET", DefaultCAURL, maxHTTPBytes, nil, "")
		if err != nil {
			return fail(1, "transport", "trustAnchor", "Cannot fetch Root CA: "+err.Error())
		}
		if root, err = parseCertAuto(raw); err != nil {
			return fail(2, "verification", "trustAnchor", "Cannot parse fetched Root CA certificate: "+err.Error())
		}
		sum := sha256.Sum256(root.RawSubjectPublicKeyInfo)
		got := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(got), []byte(DefaultRootSPKIPin)) != 1 {
			return fail(2, "verification", "trustAnchor", fmt.Sprintf("Auto-fetched Root CA SPKI pin mismatch: got=%s expected=%s", got, DefaultRootSPKIPin))
		}
	}

	step := "structure"
	stepFail := func(err error) *VerifyResult {
		var te *TransportError
		if errors.As(err, &te) {
			return fail(1, "transport", step, te.Msg)
		}
		return fail(2, "verification", step, err.Error())
	}

	pt, err := parseToken(opts.Token)
	if err != nil {
		return stepFail(err)
	}
	tst := pt.tst
	res.Serial = sp(intHex(tst.serial))
	res.GenTime = sp(fmtMillis(tst.genTime))
	res.Checks.set("structure", true, "valid CMS SignedData / TSTInfo")

	step = "cmsSignature"
	signer, err := findSigner(pt)
	if err == nil {
		err = verifyCMSSignature(pt, signer)
	}
	if err != nil {
		return stepFail(err)
	}
	res.Checks.set("cmsSignature", true, "CMS signature & ESSCertIDv2 valid")

	step = "messageImprint"
	hs := hashByOID(tst.imprintAlg)
	if hs == nil {
		return stepFail(vErr("Unsupported messageImprint hash OID: %s", tst.imprintAlg))
	}
	res.HashAlgorithm = sp(hs.label)
	res.Imprint = sp(hex.EncodeToString(tst.hashedMessage))
	expected, err := hashInput(opts.Input, hs.h)
	if err != nil {
		return fail(1, "io", "messageImprint", "Cannot read input stream: "+err.Error())
	}
	if subtle.ConstantTimeCompare(tst.hashedMessage, expected) != 1 {
		return stepFail(vErr("messageImprint mismatch: token=%x input=%x", tst.hashedMessage, expected))
	}
	res.Checks.set("messageImprint", true, fmt.Sprintf("%s matches (%s...)", hs.label, hex.EncodeToString(expected)[:16]))

	step = "policyAndNonce"
	tokenPolicy := tst.policy.String()
	res.Policy = sp(tokenPolicy)
	if tst.nonce != nil {
		res.Nonce = sp(intHex(tst.nonce))
	}
	if tokenPolicy != policy {
		return stepFail(vErr("Policy OID mismatch: token=%s expected=%s", tokenPolicy, policy))
	}
	var nonceNote string
	switch {
	case expectedNonce != nil:
		if tst.nonce == nil || tst.nonce.Cmp(expectedNonce) != 0 {
			got := "none"
			if tst.nonce != nil {
				got = intHex(tst.nonce)
			}
			return stepFail(vErr("Nonce mismatch: expected=%s token=%s", expectedNonce.Text(16), got))
		}
		nonceNote = fmt.Sprintf("nonce=%016x", expectedNonce)
	case tst.nonce != nil:
		nonceNote = "nonce=present (unchecked)"
	default:
		nonceNote = "nonce=none (unchecked)"
	}
	res.Checks.set("policyAndNonce", true, fmt.Sprintf("policy=%s, %s", tokenPolicy, nonceNote))

	step = "tsuProfile"
	if err := checkTSUProfile(signer, tst.genTime); err != nil {
		return stepFail(err)
	}
	res.Checks.set("tsuProfile", true, "CA:FALSE, critical-only timeStamping EKU, KeyUsage & validity at "+*res.GenTime)

	step = "certChain"
	issuer, chainLen, err := verifyChain(signer, pt.certs, root, tst.genTime, opts.OfflineCRL == nil && !opts.Offline, n, &res.Warnings)
	if err != nil {
		return stepFail(err)
	}
	rootSubject, err := rfc4514(root.RawSubject)
	if err != nil {
		return stepFail(err)
	}
	res.ChainLength = &chainLen
	res.RootSubject = sp(rootSubject)
	res.Checks.set("certChain", true, fmt.Sprintf("%d-cert chain verified against %s", chainLen, rootSubject))

	step = "revocation"
	var rev *RevocationInfo
	if opts.OfflineCRL != nil {
		rev, err = checkCRL(signer, issuer, opts.OfflineCRL, "offline-memory", false)
	} else {
		var target string
		var ocspAddrs []netip.Addr
		if target, ocspAddrs, err = n.selectURL(opts.OCSPURL, signer.OCSPServer, "AIA OCSP", DefaultOCSPURL, &res.Warnings); err == nil {
			rev, err = checkOCSP(signer, issuer, target, n, ocspAddrs)
			var te *TransportError
			if err != nil && errors.As(err, &te) {
				var crlTarget string
				var crlAddrs []netip.Addr
				if crlTarget, crlAddrs, err = n.selectURL(opts.CRLURL, signer.CRLDistributionPoints, "CRL distribution point", DefaultCRLURL, &res.Warnings); err == nil {
					res.Warnings = append(res.Warnings, fmt.Sprintf("OCSP transport unavailable (%s); fell back to CRL %s", te.Msg, crlTarget))
					var crlBytes []byte
					if crlBytes, err = n.fetchPinned("GET", crlTarget, maxCRLHTTPBytes, nil, "", crlAddrs); err == nil {
						rev, err = checkCRL(signer, issuer, crlBytes, crlTarget, true)
					}
				}
			}
		}
	}
	if err != nil {
		return stepFail(err)
	}
	res.Revocation = rev
	if rev.Method == "ocsp" {
		res.Checks.set("revocation", true, fmt.Sprintf("OCSP good (thisUpdate=%s, nextUpdate=%s)", rev.ThisUpdate, rev.NextUpdate))
	} else {
		res.Checks.set("revocation", true, fmt.Sprintf("CRL good (%s, nextUpdate=%s)", rev.Source, rev.NextUpdate))
	}
	res.Valid = true
	res.ExitCode = 0
	res.Error = nil
	return res
}

func isCheckStep(s string) bool {
	return strings.Contains(" structure cmsSignature messageImprint policyAndNonce tsuProfile certChain revocation ", " "+s+" ")
}
