// Package tsa is the Fidelir Public TSA SDK for Go: an RFC 3161 client and a strict 7-check verifier.
//
// The package is stateless and operates entirely in memory: it never reads or writes files, never prints, and
// never consults environment variables. All network I/O goes through a pluggable Transport, and
// certificate-embedded URLs are subject to a strict network policy (https only, public addresses only)
// unless relaxed with VerifyOptions.AllowHTTP / AllowPrivateNetwork.
//
//	res := tsa.Stamp(ctx, tsa.StampOptions{Input: tsa.Input{Data: doc}})
//	if res.OK {
//		v := tsa.Verify(ctx, tsa.VerifyOptions{Token: res.TokenDER, Input: tsa.Input{Data: doc}})
//		_ = v.Valid
//	}
//
// The normative behavior is defined in docs/sdk-contract.md.
package tsa
