package tsa

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"hash"
	"io"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// verificationError marks a cryptographic / structural / policy failure.
type verificationError struct{ msg string }

func (e *verificationError) Error() string { return e.msg }

func vErr(format string, a ...any) error { return &verificationError{fmt.Sprintf(format, a...)} }

// ── Strict DER (docs/sdk-contract.md §6) ────────────────────────────────────

var universalPrimitive = map[byte]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true, 9: true, 10: true, 12: true, 13: true,
	18: true, 19: true, 20: true, 21: true, 22: true, 23: true, 24: true, 25: true, 26: true, 27: true, 28: true, 30: true}

func derFail(reason string, off int) error {
	return vErr("Non-DER encoding: %s at offset %d", reason, off)
}

func derElementEnd(b []byte, off int) int {
	p := off + 1
	if b[off]&0x1f == 0x1f {
		for b[p]&0x80 != 0 {
			p++
		}
		p++
	}
	l := int(b[p])
	p++
	if l&0x80 != 0 {
		n := l & 0x7f
		l = 0
		for i := 0; i < n; i++ {
			l = l<<8 | int(b[p+i])
		}
		p += n
	}
	return p + l
}

func derWalk(b []byte, off, end, depth int) error {
	for off < end {
		start := off
		tag := b[off]
		off++
		if tag&0x1f == 0x1f {
			first, num := true, 0
			for {
				if off >= end {
					return derFail("truncated", start)
				}
				c := b[off]
				off++
				if first && c == 0x80 {
					return derFail("non-minimal tag", start)
				}
				first = false
				num = num<<7 | int(c&0x7f)
				if num > 1<<28 {
					return derFail("truncated", start)
				}
				if c&0x80 == 0 {
					break
				}
			}
			if num < 31 {
				return derFail("non-minimal tag", start)
			}
		}
		if off >= end {
			return derFail("truncated", start)
		}
		l := int(b[off])
		off++
		if l == 0x80 {
			return derFail("indefinite length", start)
		}
		if l&0x80 != 0 {
			n := l & 0x7f
			if n > 4 || off+n > end {
				return derFail("truncated", start)
			}
			if b[off] == 0 {
				return derFail("non-minimal length", start)
			}
			l = 0
			for i := 0; i < n; i++ {
				l = l<<8 | int(b[off+i])
			}
			off += n
			if l < 0x80 {
				return derFail("non-minimal length", start)
			}
		}
		if l > end-off {
			return derFail("truncated", start)
		}
		constructed := tag&0x20 != 0
		universal := tag&0xc0 == 0
		number := tag & 0x1f
		if universal && constructed && universalPrimitive[number] {
			return derFail("constructed primitive type", start)
		}
		if universal && !constructed {
			v := b[off : off+l]
			if number == 1 && (l != 1 || (v[0] != 0x00 && v[0] != 0xff)) {
				return derFail("invalid BOOLEAN", start)
			}
			if number == 2 || number == 10 {
				if l == 0 {
					return derFail("invalid INTEGER", start)
				}
				if l > 1 && ((v[0] == 0x00 && v[1] < 0x80) || (v[0] == 0xff && v[1] >= 0x80)) {
					return derFail("non-minimal INTEGER", start)
				}
			}
		}
		if constructed {
			if depth+1 > maxDERDepth {
				return derFail("nesting too deep", start)
			}
			if err := derWalk(b, off, off+l, depth+1); err != nil {
				return err
			}
			if tag == 0x31 {
				var prev []byte
				for p := off; p < off+l; {
					nxt := derElementEnd(b, p)
					cur := b[p:nxt]
					if prev != nil && bytes.Compare(prev, cur) > 0 {
						return derFail("SET OF not sorted", start)
					}
					prev, p = cur, nxt
				}
			}
		}
		off += l
	}
	return nil
}

func assertStrictDER(b []byte) error {
	if len(b) == 0 {
		return derFail("truncated", 0)
	}
	if err := derWalk(b, 0, len(b), 0); err != nil {
		return err
	}
	if end := derElementEnd(b, 0); end != len(b) {
		return derFail("trailing bytes", end)
	}
	return nil
}

// ── DER reading helpers (views into the received bytes) ─────────────────────

func parseOne(b []byte, what string) (asn1.RawValue, error) {
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(b, &v)
	if err != nil {
		return v, vErr("%s: %v", what, err)
	}
	if len(rest) != 0 {
		return v, vErr("%s: trailing data after DER element", what)
	}
	return v, nil
}

func children(v asn1.RawValue, what string) ([]asn1.RawValue, error) {
	if !v.IsCompound {
		return nil, vErr("%s: expected a constructed element", what)
	}
	var out []asn1.RawValue
	b := v.Bytes
	for len(b) > 0 {
		var c asn1.RawValue
		rest, err := asn1.Unmarshal(b, &c)
		if err != nil {
			return nil, vErr("%s: %v", what, err)
		}
		out = append(out, c)
		b = rest
	}
	return out, nil
}

func isUniv(v asn1.RawValue, tag int) bool { return v.Class == asn1.ClassUniversal && v.Tag == tag }
func isCtx(v asn1.RawValue, tag int) bool {
	return v.Class == asn1.ClassContextSpecific && v.Tag == tag
}

func seqOf(v asn1.RawValue, what string) ([]asn1.RawValue, error) {
	if !isUniv(v, asn1.TagSequence) || !v.IsCompound {
		return nil, vErr("%s: unexpected ASN.1 element", what)
	}
	return children(v, what)
}

func setOf(v asn1.RawValue, what string) ([]asn1.RawValue, error) {
	if !isUniv(v, asn1.TagSet) || !v.IsCompound {
		return nil, vErr("%s: unexpected ASN.1 element", what)
	}
	return children(v, what)
}

func asOID(v asn1.RawValue, what string) (asn1.ObjectIdentifier, error) {
	var oid asn1.ObjectIdentifier
	if !isUniv(v, asn1.TagOID) {
		return nil, vErr("%s: expected OBJECT IDENTIFIER", what)
	}
	if _, err := asn1.Unmarshal(v.FullBytes, &oid); err != nil {
		return nil, vErr("%s: %v", what, err)
	}
	return oid, nil
}

func asInt(v asn1.RawValue, what string) (*big.Int, error) {
	if !isUniv(v, asn1.TagInteger) {
		return nil, vErr("%s: expected INTEGER", what)
	}
	return intFromBytes(v.Bytes, what)
}

func intFromBytes(b []byte, what string) (*big.Int, error) {
	if len(b) == 0 {
		return nil, vErr("%s: empty INTEGER", what)
	}
	n := new(big.Int).SetBytes(b)
	if b[0]&0x80 != 0 {
		n.Sub(n, new(big.Int).Lsh(big.NewInt(1), uint(len(b)*8)))
	}
	return n, nil
}

func asOctets(v asn1.RawValue, what string) ([]byte, error) {
	if !isUniv(v, asn1.TagOctetString) || v.IsCompound {
		return nil, vErr("%s: expected OCTET STRING", what)
	}
	return v.Bytes, nil
}

func algOID(v asn1.RawValue, what string) (asn1.ObjectIdentifier, error) {
	kids, err := seqOf(v, what)
	if err != nil {
		return nil, err
	}
	if len(kids) < 1 || len(kids) > 2 {
		return nil, vErr("%s: malformed AlgorithmIdentifier", what)
	}
	return asOID(kids[0], what)
}

func intHex(n *big.Int) string { return n.Text(16) }

// ── Hashes ──────────────────────────────────────────────────────────────────

type hashSpec struct {
	name  string
	label string
	oid   asn1.ObjectIdentifier
	h     crypto.Hash
}

var hashSpecs = []hashSpec{
	{"sha256", "SHA-256", oidSHA256, crypto.SHA256},
	{"sha384", "SHA-384", oidSHA384, crypto.SHA384},
	{"sha512", "SHA-512", oidSHA512, crypto.SHA512},
}

func hashByName(name string) *hashSpec {
	for i := range hashSpecs {
		if hashSpecs[i].name == strings.ToLower(strings.TrimSpace(name)) {
			return &hashSpecs[i]
		}
	}
	return nil
}

func hashByOID(oid asn1.ObjectIdentifier) *hashSpec {
	for i := range hashSpecs {
		if hashSpecs[i].oid.Equal(oid) {
			return &hashSpecs[i]
		}
	}
	return nil
}

func newHasher(h crypto.Hash) hash.Hash {
	switch h {
	case crypto.SHA384:
		return sha512.New384()
	case crypto.SHA512:
		return sha512.New()
	default:
		return sha256.New()
	}
}

func digestOf(h crypto.Hash, b []byte) []byte {
	x := newHasher(h)
	x.Write(b)
	return x.Sum(nil)
}

// Input selects exactly one document source.
type Input struct {
	Data   []byte    // document bytes
	Stream io.Reader // read to EOF, never closed by the SDK
	Digest []byte    // precomputed hash
}

func (in Input) count() int {
	n := 0
	if in.Data != nil {
		n++
	}
	if in.Stream != nil {
		n++
	}
	if in.Digest != nil {
		n++
	}
	return n
}

func hashInput(in Input, h crypto.Hash) ([]byte, error) {
	if in.Digest != nil {
		return append([]byte(nil), in.Digest...), nil
	}
	x := newHasher(h)
	if in.Data != nil {
		x.Write(in.Data)
	} else if _, err := io.Copy(x, in.Stream); err != nil {
		return nil, err
	}
	return x.Sum(nil), nil
}

// ── Times ───────────────────────────────────────────────────────────────────

var canonicalGenTimeRE = regexp.MustCompile(`^(\d{14})(?:\.(\d*[1-9]))?Z$`)

func parseGenTime(v asn1.RawValue) (time.Time, error) {
	if !isUniv(v, asn1.TagGeneralizedTime) || v.IsCompound {
		return time.Time{}, vErr("TSTInfo.genTime: expected GeneralizedTime")
	}
	s := string(v.Bytes)
	m := canonicalGenTimeRE.FindStringSubmatch(s)
	if m == nil {
		return time.Time{}, vErr("Non-canonical genTime (must be YYYYMMDDHHMMSS[.f]Z without trailing zeros): %q", s)
	}
	base, err := time.Parse("20060102150405", m[1])
	if err != nil || base.Format("20060102150405") != m[1] {
		return time.Time{}, vErr("Invalid calendar date in genTime %q", s)
	}
	if m[2] != "" {
		frac := m[2]
		if len(frac) > 9 {
			frac = frac[:9]
		}
		n, _ := strconv.Atoi(frac + strings.Repeat("0", 9-len(frac)))
		base = base.Add(time.Duration(n))
	}
	return base.UTC(), nil
}

func fmtMillis(t time.Time) string  { return t.UTC().Truncate(time.Millisecond).Format(genTimeLayout) }
func fmtSeconds(t time.Time) string { return t.UTC().Format(isoSecondsLayout) }

// ── RFC 3161 / CMS structure ────────────────────────────────────────────────

var pkiStatusLabels = map[int64]string{0: "granted", 1: "grantedWithMods", 2: "rejection", 3: "waiting",
	4: "revocationWarning", 5: "revocationNotification"}

func pkiStatusName(s int64) string {
	if l, ok := pkiStatusLabels[s]; ok {
		return l
	}
	return fmt.Sprintf("status(%d)", s)
}

var failInfoBits = []struct {
	bit  int
	name string
}{{0, "badAlg"}, {2, "badRequest"}, {5, "badDataFormat"}, {14, "timeNotAvailable"}, {15, "unacceptedPolicy"},
	{16, "unacceptedExtension"}, {17, "addInfoNotAvailable"}, {25, "systemFailure"}}

type timeStampResp struct {
	status     int64
	statusText []string
	failInfo   []string
	token      []byte
}

func parseTimeStampResp(b []byte) (*timeStampResp, error) {
	top, err := parseOne(b, "TimeStampResp")
	if err != nil {
		return nil, err
	}
	kids, err := seqOf(top, "TimeStampResp")
	if err != nil {
		return nil, err
	}
	if len(kids) < 1 || len(kids) > 2 {
		return nil, vErr("TimeStampResp: unexpected number of fields")
	}
	si, err := seqOf(kids[0], "PKIStatusInfo")
	if err != nil || len(si) < 1 {
		return nil, vErr("PKIStatusInfo: malformed")
	}
	st, err := asInt(si[0], "PKIStatusInfo.status")
	if err != nil {
		return nil, err
	}
	out := &timeStampResp{status: st.Int64()}
	for _, n := range si[1:] {
		switch {
		case isUniv(n, asn1.TagSequence):
			strs, err := children(n, "PKIFreeText")
			if err != nil {
				return nil, err
			}
			for _, s := range strs {
				out.statusText = append(out.statusText, string(s.Bytes))
			}
		case isUniv(n, asn1.TagBitString):
			var bs asn1.BitString
			if _, err := asn1.Unmarshal(n.FullBytes, &bs); err != nil {
				return nil, vErr("PKIStatusInfo.failInfo: %v", err)
			}
			for _, f := range failInfoBits {
				if bs.At(f.bit) == 1 {
					out.failInfo = append(out.failInfo, f.name)
				}
			}
		default:
			return nil, vErr("PKIStatusInfo: unexpected field")
		}
	}
	if len(kids) == 2 {
		if !isUniv(kids[1], asn1.TagSequence) {
			return nil, vErr("timeStampToken: unexpected ASN.1 element")
		}
		out.token = kids[1].FullBytes
	}
	return out, nil
}

type signerInfo struct {
	sidIssuer   []byte
	sidSerial   *big.Int
	sidSKI      []byte
	digestAlg   asn1.ObjectIdentifier
	signedAttrs []byte // re-tagged as SET (0x31), exact received bytes otherwise
	attrs       []cmsAttr
	sigAlg      asn1.ObjectIdentifier
	signature   []byte
}

type cmsAttr struct {
	typ    asn1.ObjectIdentifier
	values []asn1.RawValue
}

func parseSignerInfo(v asn1.RawValue) (*signerInfo, error) {
	kids, err := seqOf(v, "SignerInfo")
	if err != nil {
		return nil, err
	}
	si := &signerInfo{}
	i := 0
	next := func() (asn1.RawValue, bool) {
		if i < len(kids) {
			i++
			return kids[i-1], true
		}
		return asn1.RawValue{}, false
	}
	ver, ok := next()
	if !ok {
		return nil, vErr("SignerInfo: missing fields")
	}
	if _, err := asInt(ver, "SignerInfo.version"); err != nil {
		return nil, err
	}
	sid, _ := next()
	switch {
	case isUniv(sid, asn1.TagSequence) && sid.IsCompound:
		s, err := children(sid, "IssuerAndSerialNumber")
		if err != nil || len(s) != 2 || !isUniv(s[0], asn1.TagSequence) {
			return nil, vErr("IssuerAndSerialNumber: malformed")
		}
		si.sidIssuer = s[0].FullBytes
		if si.sidSerial, err = asInt(s[1], "IssuerAndSerialNumber.serialNumber"); err != nil {
			return nil, err
		}
	case isCtx(sid, 0) && !sid.IsCompound:
		si.sidSKI = sid.Bytes
	default:
		return nil, vErr("Unsupported SignerIdentifier type")
	}
	d, _ := next()
	if si.digestAlg, err = algOID(d, "SignerInfo.digestAlgorithm"); err != nil {
		return nil, err
	}
	if i < len(kids) && isCtx(kids[i], 0) {
		sa, _ := next()
		if !sa.IsCompound {
			return nil, vErr("SignerInfo.signedAttrs: expected constructed [0]")
		}
		set := append([]byte(nil), sa.FullBytes...)
		set[0] = 0x31
		si.signedAttrs = set
		items, err := children(sa, "signedAttrs")
		if err != nil {
			return nil, err
		}
		for _, a := range items {
			ak, err := seqOf(a, "Attribute")
			if err != nil || len(ak) != 2 {
				return nil, vErr("Attribute: malformed")
			}
			typ, err := asOID(ak[0], "Attribute.type")
			if err != nil {
				return nil, err
			}
			vals, err := setOf(ak[1], "Attribute.values")
			if err != nil {
				return nil, err
			}
			si.attrs = append(si.attrs, cmsAttr{typ, vals})
		}
	}
	sa, ok := next()
	if !ok {
		return nil, vErr("SignerInfo: missing signatureAlgorithm")
	}
	if si.sigAlg, err = algOID(sa, "SignerInfo.signatureAlgorithm"); err != nil {
		return nil, err
	}
	sig, ok := next()
	if !ok {
		return nil, vErr("SignerInfo: missing signature")
	}
	if si.signature, err = asOctets(sig, "SignerInfo.signature"); err != nil {
		return nil, err
	}
	if i < len(kids) && isCtx(kids[i], 1) {
		i++
	}
	if i != len(kids) {
		return nil, vErr("SignerInfo: unexpected trailing fields")
	}
	return si, nil
}

type signedData struct {
	eContentType asn1.ObjectIdentifier
	eContent     []byte
	certificates [][]byte
	signerInfos  []asn1.RawValue
}

func parseSignedData(der []byte) (*signedData, error) {
	ci, err := parseOne(der, "ContentInfo")
	if err != nil {
		return nil, err
	}
	ck, err := seqOf(ci, "ContentInfo")
	if err != nil {
		return nil, err
	}
	if len(ck) != 2 {
		return nil, vErr("ContentInfo: unexpected number of fields")
	}
	ct, err := asOID(ck[0], "ContentInfo.contentType")
	if err != nil {
		return nil, err
	}
	if !ct.Equal(oidSignedData) {
		return nil, vErr("Token content is not CMS SignedData (%s)", ct)
	}
	if !isCtx(ck[1], 0) || !ck[1].IsCompound {
		return nil, vErr("ContentInfo.content: expected [0]")
	}
	wrapped, err := children(ck[1], "ContentInfo.content")
	if err != nil || len(wrapped) != 1 {
		return nil, vErr("ContentInfo.content: malformed")
	}
	kids, err := seqOf(wrapped[0], "SignedData")
	if err != nil {
		return nil, err
	}
	if len(kids) < 4 {
		return nil, vErr("SignedData: missing fields")
	}
	out := &signedData{}
	if _, err := asInt(kids[0], "SignedData.version"); err != nil {
		return nil, err
	}
	if _, err := setOf(kids[1], "SignedData.digestAlgorithms"); err != nil {
		return nil, err
	}
	encap, err := seqOf(kids[2], "EncapsulatedContentInfo")
	if err != nil {
		return nil, err
	}
	if len(encap) < 1 || len(encap) > 2 {
		return nil, vErr("EncapsulatedContentInfo: malformed")
	}
	if out.eContentType, err = asOID(encap[0], "eContentType"); err != nil {
		return nil, err
	}
	if len(encap) == 2 {
		if !isCtx(encap[1], 0) || !encap[1].IsCompound {
			return nil, vErr("eContent: expected [0]")
		}
		inner, err := children(encap[1], "eContent")
		if err != nil || len(inner) != 1 {
			return nil, vErr("eContent: malformed")
		}
		if out.eContent, err = asOctets(inner[0], "eContent"); err != nil {
			return nil, err
		}
	}
	i := 3
	if i < len(kids) && isCtx(kids[i], 0) {
		if !kids[i].IsCompound {
			return nil, vErr("SignedData.certificates: expected constructed [0]")
		}
		certs, err := children(kids[i], "SignedData.certificates")
		if err != nil {
			return nil, err
		}
		for _, c := range certs {
			if isUniv(c, asn1.TagSequence) && c.IsCompound {
				out.certificates = append(out.certificates, c.FullBytes)
			}
		}
		i++
	}
	if i < len(kids) && isCtx(kids[i], 1) {
		i++
	}
	if i != len(kids)-1 {
		return nil, vErr("SignedData: unexpected trailing fields")
	}
	if out.signerInfos, err = setOf(kids[i], "SignedData.signerInfos"); err != nil {
		return nil, err
	}
	return out, nil
}

type accuracy struct{ seconds, millis, micros int64 }

type tstInfo struct {
	version       int64
	policy        asn1.ObjectIdentifier
	imprintAlg    asn1.ObjectIdentifier
	hashedMessage []byte
	serial        *big.Int
	genTime       time.Time
	accuracy      *accuracy
	nonce         *big.Int
}

func parseTSTInfo(der []byte) (*tstInfo, error) {
	top, err := parseOne(der, "TSTInfo")
	if err != nil {
		return nil, err
	}
	kids, err := seqOf(top, "TSTInfo")
	if err != nil {
		return nil, err
	}
	if len(kids) < 5 {
		return nil, vErr("TSTInfo: missing mandatory fields")
	}
	t := &tstInfo{}
	v, err := asInt(kids[0], "TSTInfo.version")
	if err != nil {
		return nil, err
	}
	t.version = v.Int64()
	if t.policy, err = asOID(kids[1], "TSTInfo.policy"); err != nil {
		return nil, err
	}
	mi, err := seqOf(kids[2], "TSTInfo.messageImprint")
	if err != nil || len(mi) != 2 {
		return nil, vErr("TSTInfo.messageImprint: malformed")
	}
	if t.imprintAlg, err = algOID(mi[0], "messageImprint.hashAlgorithm"); err != nil {
		return nil, err
	}
	if t.hashedMessage, err = asOctets(mi[1], "messageImprint.hashedMessage"); err != nil {
		return nil, err
	}
	if t.serial, err = asInt(kids[3], "TSTInfo.serialNumber"); err != nil {
		return nil, err
	}
	if t.genTime, err = parseGenTime(kids[4]); err != nil {
		return nil, err
	}
	stage := 0
	for _, n := range kids[5:] {
		var s int
		switch {
		case isUniv(n, asn1.TagSequence) && n.IsCompound:
			s = 1
			acc := &accuracy{}
			parts, err := children(n, "TSTInfo.accuracy")
			if err != nil {
				return nil, err
			}
			for _, p := range parts {
				x, err := intFromBytes(p.Bytes, "accuracy")
				if err != nil {
					return nil, err
				}
				switch {
				case isUniv(p, asn1.TagInteger):
					acc.seconds = x.Int64()
				case isCtx(p, 0) && !p.IsCompound:
					acc.millis = x.Int64()
				case isCtx(p, 1) && !p.IsCompound:
					acc.micros = x.Int64()
				default:
					return nil, vErr("TSTInfo.accuracy: unexpected field")
				}
			}
			t.accuracy = acc
		case isUniv(n, asn1.TagBoolean):
			s = 2
		case isUniv(n, asn1.TagInteger):
			s = 3
			if t.nonce, err = asInt(n, "TSTInfo.nonce"); err != nil {
				return nil, err
			}
		case isCtx(n, 0):
			s = 4
		case isCtx(n, 1):
			s = 5
		default:
			return nil, vErr("TSTInfo: unexpected optional field")
		}
		if s <= stage {
			return nil, vErr("TSTInfo: duplicated or out-of-order optional field")
		}
		stage = s
	}
	return t, nil
}

func formatAccuracy(a *accuracy) string {
	if a == nil {
		return "unspecified"
	}
	var parts []string
	if a.seconds > 0 {
		parts = append(parts, fmt.Sprintf("%ds", a.seconds))
	}
	if a.millis > 0 {
		parts = append(parts, fmt.Sprintf("%dms", a.millis))
	}
	if a.micros > 0 {
		parts = append(parts, fmt.Sprintf("%dus", a.micros))
	}
	if len(parts) == 0 {
		return "unspecified"
	}
	return strings.Join(parts, " ")
}

// ── X.509 Name → RFC 4514 (§10) ─────────────────────────────────────────────

var nameShort = map[string]string{
	"2.5.4.3": "CN", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C",
	"2.5.4.9": "STREET", "0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID",
}

func decodeDirectoryString(v asn1.RawValue) (string, bool) {
	if v.Class != asn1.ClassUniversal || v.IsCompound {
		return "", false
	}
	switch v.Tag {
	case 12:
		return string(v.Bytes), true
	case 18, 19, 20, 22, 26:
		r := make([]rune, len(v.Bytes))
		for i, c := range v.Bytes {
			r[i] = rune(c)
		}
		return string(r), true
	case 30:
		if len(v.Bytes)%2 == 0 {
			u := make([]uint16, len(v.Bytes)/2)
			for i := range u {
				u[i] = binary.BigEndian.Uint16(v.Bytes[2*i:])
			}
			return string(utf16.Decode(u)), true
		}
	case 28:
		if len(v.Bytes)%4 == 0 {
			r := make([]rune, len(v.Bytes)/4)
			for i := range r {
				r[i] = rune(binary.BigEndian.Uint32(v.Bytes[4*i:]))
			}
			return string(r), true
		}
	}
	return "", false
}

func escapeDN(s string) string {
	var b strings.Builder
	for _, c := range s {
		switch c {
		case '\\', '"', '+', ',', ';', '<', '>':
			b.WriteRune('\\')
			b.WriteRune(c)
		case 0:
			b.WriteString("\\00")
		default:
			b.WriteRune(c)
		}
	}
	out := b.String()
	if strings.HasPrefix(out, " ") || strings.HasPrefix(out, "#") {
		out = "\\" + out
	}
	if strings.HasSuffix(out, " ") && !strings.HasSuffix(out, "\\ ") {
		out = out[:len(out)-1] + "\\ "
	}
	return out
}

func rfc4514(nameDER []byte) (string, error) {
	top, err := parseOne(nameDER, "Name")
	if err != nil {
		return "", err
	}
	rdns, err := seqOf(top, "Name")
	if err != nil {
		return "", err
	}
	out := make([]string, 0, len(rdns))
	for i := len(rdns) - 1; i >= 0; i-- {
		atvs, err := setOf(rdns[i], "RelativeDistinguishedName")
		if err != nil {
			return "", err
		}
		parts := make([]string, 0, len(atvs))
		for _, atv := range atvs {
			k, err := seqOf(atv, "AttributeTypeAndValue")
			if err != nil || len(k) != 2 {
				return "", vErr("AttributeTypeAndValue: malformed")
			}
			oid, err := asOID(k[0], "AttributeType")
			if err != nil {
				return "", err
			}
			key := oid.String()
			if s, ok := nameShort[key]; ok {
				key = s
			}
			if s, ok := decodeDirectoryString(k[1]); ok {
				parts = append(parts, key+"="+escapeDN(s))
			} else {
				parts = append(parts, fmt.Sprintf("%s=#%x", key, k[1].FullBytes))
			}
		}
		out = append(out, strings.Join(parts, "+"))
	}
	return strings.Join(out, ","), nil
}
