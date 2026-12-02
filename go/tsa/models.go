package tsa

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
)

// ErrorInfo describes a failure. Category is one of: usage, io, transport, verification.
type ErrorInfo struct {
	Category string `json:"category"`
	Step     string `json:"step"`
	Message  string `json:"message"`
}

// CheckResult is the outcome of one of the 7 verification checks.
type CheckResult struct {
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// NamedCheck is one entry of Checks.
type NamedCheck struct {
	Name string
	CheckResult
}

// Checks holds the executed checks in execution order; it serializes as a JSON object.
type Checks []NamedCheck

// Get returns the named check, if it was executed.
func (c Checks) Get(name string) (CheckResult, bool) {
	for _, x := range c {
		if x.Name == name {
			return x.CheckResult, true
		}
	}
	return CheckResult{}, false
}

func (c *Checks) set(name string, passed bool, detail string) {
	for i := range *c {
		if (*c)[i].Name == name {
			(*c)[i].CheckResult = CheckResult{passed, detail}
			return
		}
	}
	*c = append(*c, NamedCheck{name, CheckResult{passed, detail}})
}

// MarshalJSON writes the checks as an object, preserving execution order.
func (c Checks) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, x := range c {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(x.Name)
		v, err := json.Marshal(x.CheckResult)
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// RevocationInfo describes the revocation evidence that was used.
type RevocationInfo struct {
	Method       string `json:"method"` // "ocsp" | "crl"
	Status       string `json:"status"` // "good"
	Source       string `json:"source"`
	ThisUpdate   string `json:"thisUpdate"`
	NextUpdate   string `json:"nextUpdate"`
	FallbackUsed bool   `json:"fallbackUsed"`
}

// StampResult is the structured outcome of Stamp. TokenDER is not serialized by default;
// use JSON(true) to include tokenBase64.
type StampResult struct {
	OK            bool       `json:"ok"`
	ExitCode      int        `json:"exitCode"`
	Status        *string    `json:"status"`
	Policy        *string    `json:"policy"`
	HashAlgorithm *string    `json:"hashAlgorithm"`
	Imprint       *string    `json:"imprint"`
	Nonce         *string    `json:"nonce"`
	Serial        *string    `json:"serial"`
	GenTime       *string    `json:"genTime"`
	Accuracy      *string    `json:"accuracy"`
	TokenSize     int        `json:"tokenSize"`
	Error         *ErrorInfo `json:"error"`

	TokenDER []byte `json:"-"`
}

// VerifyResult is the structured outcome of Verify (never a Go error for verification failures).
type VerifyResult struct {
	Valid         bool            `json:"valid"`
	ExitCode      int             `json:"exitCode"`
	Serial        *string         `json:"serial"`
	GenTime       *string         `json:"genTime"`
	Policy        *string         `json:"policy"`
	HashAlgorithm *string         `json:"hashAlgorithm"`
	Imprint       *string         `json:"imprint"`
	Nonce         *string         `json:"nonce"`
	ChainLength   *int            `json:"chainLength"`
	RootSubject   *string         `json:"rootSubject"`
	Revocation    *RevocationInfo `json:"revocation"`
	Checks        Checks          `json:"checks"`
	Warnings      []string        `json:"warnings"`
	Error         *ErrorInfo      `json:"error"`
}

func sp(s string) *string { return &s }

// JSON serializes the result. includeTokenBase64 adds "tokenBase64" when the token is available.
func (r *StampResult) JSON(includeTokenBase64 bool) ([]byte, error) {
	if !includeTokenBase64 || r.TokenDER == nil {
		return json.MarshalIndent(r, "", "  ")
	}
	type alias StampResult
	return json.MarshalIndent(struct {
		*alias
		TokenBase64 string `json:"tokenBase64"`
	}{(*alias)(r), base64.StdEncoding.EncodeToString(r.TokenDER)}, "", "  ")
}

// JSON serializes the result.
func (r *VerifyResult) JSON() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func newVerifyResult() *VerifyResult {
	return &VerifyResult{ExitCode: 2, Checks: Checks{}, Warnings: []string{}}
}
