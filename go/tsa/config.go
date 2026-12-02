package tsa

import (
	"encoding/asn1"
	"time"
)

// Version is the SDK version.
const Version = "1.0.0"

// Exported defaults.
const (
	DefaultTSAURL    = "https://trust.fidelir.com/tsa"
	DefaultPolicyOID = "0.4.0.2023.1.1"
	DefaultCAURL     = "https://trust.fidelir.com/cer/root.cer"
	DefaultOCSPURL   = "https://trust.fidelir.com/ocsp/root"
	DefaultCRLURL    = "https://trust.fidelir.com/crl/root.crl"
	// DefaultRootSPKIPin is the SHA-256 of the SubjectPublicKeyInfo DER of the Fidelir Trust Services Root CA.
	DefaultRootSPKIPin = "5ca9772d54a693cb7cbe9f44339b9d133b38cb3897c3ba1217f4438460f10dfd"
	DefaultTimeout     = 15 * time.Second
)

const (
	userAgent             = "fidelir-tsa-go/1.0"
	clockSkew             = 5 * time.Minute
	maxTimeout            = 600 * time.Second
	maxHTTPBytes          = 2 * 1024 * 1024
	maxCRLHTTPBytes       = 10 * 1024 * 1024
	maxAIAFetches         = 4
	maxChainIntermediates = 8
	maxDERDepth           = 32
	minRSABits            = 2048
	maxRSABits            = 8192
	genTimeLayout         = "2006-01-02T15:04:05.000Z"
	isoSecondsLayout      = "2006-01-02T15:04:05Z"
)

var (
	oidSignedData      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfo         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidContentType     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSigningCertV2   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidSHA1            = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidRSAEncryption   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAWithSHA256   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidRSAWithSHA384   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidRSAWithSHA512   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSAWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSAWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidExtKeyUsage     = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtBasicConstr  = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidExtEKU          = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidExtDeltaCRL     = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidExtIDP          = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidOCSPBasic       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidOCSPNoCheck     = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}
	oidEKUTimeStamping = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}
	oidEKUOCSPSigning  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 9}
	oidExtAIA          = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
	oidExtCDP          = asn1.ObjectIdentifier{2, 5, 29, 31}
	oidADOCSP          = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1}
	oidADCAIssuers     = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 2}
)
