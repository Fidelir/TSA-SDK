// Fidelir Public TSA — JSON-only test harness over the in-memory SDK (package tsa). Performs all file I/O.
//
//	go run . stamp  (--file <path> | --text <str> | --digest <hex>) [--out token.tst] [--tsa-url URL] [--policy OID]
//	                [--hash sha256|sha384|sha512] [--include-token-base64]
//	go run . verify --token <token.tst> (--file <path> | --text <str> | --digest <hex>) [--nonce HEX] [--policy OID]
//	                [--ca root.cer] [--ocsp-url URL] [--crl-url URL] [--offline-crl root.crl] [--offline]
//	                [--allow-http] [--allow-private-network]
//
// Always prints exactly one JSON document to stdout.
// Exit codes: 0 success, 1 usage/I/O/network error, 2 cryptographic/policy/chain/revocation failure.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/fidelir/tsa-sdk/go/tsa"
)

const maxFileBytes = 16 * 1024 * 1024

type harnessError struct{ info tsa.ErrorInfo }

func (e *harnessError) Error() string { return e.info.Message }

func hErr(category, step, msg string) error {
	return &harnessError{tsa.ErrorInfo{Category: category, Step: step, Message: msg}}
}

func main() {
	if len(os.Args) < 2 {
		os.Exit(printVerifyFail(hErr("usage", "cli", "Subcommand required (stamp or verify)")))
	}
	switch os.Args[1] {
	case "stamp":
		os.Exit(runStamp(os.Args[2:]))
	case "verify":
		os.Exit(runVerify(os.Args[2:]))
	case "-h", "--help", "help":
		fmt.Fprintln(os.Stderr, "Usage: go run . <stamp|verify> [options] (see header of main.go)")
		os.Exit(0)
	default:
		os.Exit(printVerifyFail(hErr("usage", "cli", fmt.Sprintf("Unknown subcommand %q (expected stamp or verify)", os.Args[1]))))
	}
}

func errInfo(err error) *tsa.ErrorInfo {
	var he *harnessError
	if errors.As(err, &he) {
		return &he.info
	}
	return &tsa.ErrorInfo{Category: "io", Step: "input", Message: err.Error()}
}

func printVerifyFail(err error) int {
	r := &tsa.VerifyResult{ExitCode: 1, Checks: tsa.Checks{}, Warnings: []string{}, Error: errInfo(err)}
	out, _ := r.JSON()
	fmt.Println(string(out))
	return 1
}

func readFile(path, label string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, hErr("io", "input", fmt.Sprintf("Cannot read %s file: %v", label, err))
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, hErr("io", "input", fmt.Sprintf("Cannot read %s file: %v", label, err))
	}
	if len(data) > maxFileBytes {
		return nil, hErr("io", "input", fmt.Sprintf("%s file exceeds %d bytes", label, maxFileBytes))
	}
	return data, nil
}

type inputFlags struct {
	file, text, digest string
	visited            map[string]bool
}

func addInputFlags(fs *flag.FlagSet) *inputFlags {
	in := &inputFlags{}
	fs.StringVar(&in.file, "file", "", "File to hash (streamed)")
	fs.StringVar(&in.text, "text", "", "UTF-8 string to hash")
	fs.StringVar(&in.digest, "digest", "", "Precomputed digest (hex)")
	return in
}

// open builds the SDK input; --file is opened as a caller-owned stream that the returned closer releases.
func (in *inputFlags) open() (tsa.Input, func(), error) {
	var out tsa.Input
	if in.visited["text"] {
		out.Data = []byte(in.text)
	}
	if in.visited["digest"] {
		d, err := hex.DecodeString(in.digest)
		if err != nil || len(d) == 0 {
			return out, func() {}, hErr("usage", "cli", fmt.Sprintf("Invalid --digest hex: %q", in.digest))
		}
		out.Digest = d
	}
	if in.visited["file"] {
		f, err := os.Open(in.file)
		if err != nil {
			return out, func() {}, hErr("io", "input", fmt.Sprintf("Cannot read input file: %v", err))
		}
		out.Stream = f
		return out, func() { f.Close() }, nil
	}
	return out, func() {}, nil
}

func parse(fs *flag.FlagSet, args []string, in *inputFlags) error {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return hErr("usage", "cli", err.Error())
	}
	if fs.NArg() > 0 {
		return hErr("usage", "cli", "Unexpected argument: "+fs.Arg(0))
	}
	in.visited = map[string]bool{}
	fs.Visit(func(f *flag.Flag) { in.visited[f.Name] = true })
	return nil
}

func writeAtomic(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := fmt.Sprintf("%s.%d.tmp", path, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func runStamp(args []string) int {
	fs := flag.NewFlagSet("stamp", flag.ContinueOnError)
	in := addInputFlags(fs)
	out := fs.String("out", "token.tst", "")
	tsaURL := fs.String("tsa-url", tsa.DefaultTSAURL, "")
	policy := fs.String("policy", tsa.DefaultPolicyOID, "")
	hashName := fs.String("hash", "sha256", "")
	incB64 := fs.Bool("include-token-base64", false, "")

	r, err := func() (*tsa.StampResult, error) {
		if err := parse(fs, args, in); err != nil {
			return nil, err
		}
		input, closer, err := in.open()
		defer closer()
		if err != nil {
			return nil, err
		}
		r := tsa.Stamp(context.Background(), tsa.StampOptions{Input: input, TSAURL: *tsaURL, PolicyOID: *policy, HashAlg: *hashName})
		if r.OK && r.TokenDER != nil {
			if err := writeAtomic(*out, r.TokenDER); err != nil {
				return nil, hErr("io", "output", fmt.Sprintf("Cannot write token file: %v", err))
			}
		}
		return r, nil
	}()
	if err != nil {
		r = &tsa.StampResult{ExitCode: 1, Error: errInfo(err)}
	}
	b, _ := r.JSON(*incB64)
	fmt.Println(string(b))
	return r.ExitCode
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	token := fs.String("token", "", "")
	in := addInputFlags(fs)
	nonce := fs.String("nonce", "", "")
	policy := fs.String("policy", tsa.DefaultPolicyOID, "")
	ca := fs.String("ca", "", "")
	ocsp := fs.String("ocsp-url", "", "")
	crl := fs.String("crl-url", "", "")
	offlineCRL := fs.String("offline-crl", "", "")
	offline := fs.Bool("offline", false, "")
	allowHTTP := fs.Bool("allow-http", false, "")
	allowPrivate := fs.Bool("allow-private-network", false, "")

	r, err := func() (*tsa.VerifyResult, error) {
		if err := parse(fs, args, in); err != nil {
			return nil, err
		}
		if !in.visited["token"] {
			return nil, hErr("usage", "cli", "the following arguments are required: --token")
		}
		opts := tsa.VerifyOptions{PolicyOID: *policy, OCSPURL: *ocsp, CRLURL: *crl,
			Offline: *offline, AllowHTTP: *allowHTTP, AllowPrivateNetwork: *allowPrivate}
		var err error
		if opts.Token, err = readFile(*token, "token"); err != nil {
			return nil, err
		}
		if *ca != "" {
			if opts.CA, err = readFile(*ca, "CA"); err != nil {
				return nil, err
			}
		}
		if *offlineCRL != "" {
			if opts.OfflineCRL, err = readFile(*offlineCRL, "CRL"); err != nil {
				return nil, err
			}
		}
		if in.visited["nonce"] {
			opts.Nonce = nonce
		}
		input, closer, err := in.open()
		defer closer()
		if err != nil {
			return nil, err
		}
		opts.Input = input
		return tsa.Verify(context.Background(), opts), nil
	}()
	if err != nil {
		return printVerifyFail(err)
	}
	b, _ := r.JSON()
	fmt.Println(string(b))
	return r.ExitCode
}
