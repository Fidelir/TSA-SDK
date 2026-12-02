//! JSON-only test harness over the in-memory `fidelir_tsa` SDK. Performs all file I/O.
//!
//!   stamp  (--file <path> | --text <str> | --digest <hex>) [--out token.tst] [--hash sha256|sha384|sha512]
//!          [--tsa-url URL] [--policy OID] [--include-token-base64]
//!   verify --token <token.tst> (--file <path> | --text <str> | --digest <hex>) [--nonce HEX] [--policy OID]
//!          [--ca root.cer] [--ocsp-url URL] [--crl-url URL] [--offline-crl root.crl] [--offline]
//!          [--allow-http] [--allow-private-network]

use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process;

use fidelir_tsa::{stamp, verify, ErrorInfo, StampOptions, StampResult, VerifyOptions, VerifyResult};

const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

struct Fail(ErrorInfo);

fn fail(category: &str, step: &str, message: impl Into<String>) -> Fail {
    Fail(ErrorInfo {
        category: category.into(),
        step: step.into(),
        message: message.into(),
    })
}

struct Args {
    values: HashMap<String, String>,
    flags: Vec<String>,
}

impl Args {
    fn get(&self, k: &str) -> Option<&str> {
        self.values.get(k).map(String::as_str)
    }

    fn flag(&self, k: &str) -> bool {
        self.flags.iter().any(|f| f == k)
    }
}

fn parse_args(args: &[String], valued: &[&str], booleans: &[&str]) -> Result<Args, Fail> {
    let mut out = Args {
        values: HashMap::new(),
        flags: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let Some(body) = a.strip_prefix("--") else {
            return Err(fail("usage", "cli", format!("unrecognized arguments: {a}")));
        };
        let (key, inline) = match body.split_once('=') {
            Some((k, v)) => (k, Some(v.to_string())),
            None => (body, None),
        };
        if booleans.contains(&key) && inline.is_none() {
            out.flags.push(key.to_string());
            i += 1;
        } else if valued.contains(&key) {
            let v = match inline {
                Some(v) => v,
                None => {
                    i += 1;
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| fail("usage", "cli", format!("argument --{key}: expected one argument")))?
                }
            };
            out.values.insert(key.to_string(), v);
            i += 1;
        } else {
            return Err(fail("usage", "cli", format!("unrecognized arguments: {a}")));
        }
    }
    Ok(out)
}

fn read_file(path: &str, label: &str) -> Result<Vec<u8>, Fail> {
    let f = fs::File::open(path).map_err(|e| fail("io", "input", format!("Cannot read {label} file: {path}: {e}")))?;
    let mut data = Vec::new();
    f.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| fail("io", "input", format!("Cannot read {label} file: {path}: {e}")))?;
    if data.len() as u64 > MAX_FILE_BYTES {
        return Err(fail(
            "io",
            "input",
            format!("{label} file exceeds {MAX_FILE_BYTES} bytes"),
        ));
    }
    Ok(data)
}

struct Inputs {
    data: Option<Vec<u8>>,
    digest: Option<Vec<u8>>,
    file: Option<fs::File>,
}

fn open_inputs(a: &Args) -> Result<Inputs, Fail> {
    let mut inp = Inputs {
        data: a.get("text").map(|t| t.as_bytes().to_vec()),
        digest: None,
        file: None,
    };
    if let Some(d) = a.get("digest") {
        match hex::decode(d) {
            Ok(v) if !v.is_empty() => inp.digest = Some(v),
            _ => return Err(fail("usage", "cli", format!("Invalid --digest hex: {d:?}"))),
        }
    }
    if let Some(p) = a.get("file") {
        inp.file = Some(fs::File::open(p).map_err(|e| fail("io", "input", format!("Cannot read input file: {p}: {e}")))?);
    }
    Ok(inp)
}

fn write_atomic(path: &str, data: &[u8]) -> std::io::Result<()> {
    let p = Path::new(path);
    if let Some(dir) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir)?;
    }
    let tmp = format!("{path}.{}.tmp", process::id());
    fs::write(&tmp, data)?;
    fs::rename(&tmp, p).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

fn run_stamp(args: &[String]) -> i32 {
    let include_b64 = args.iter().any(|a| a == "--include-token-base64");
    let result = (|| -> Result<StampResult, Fail> {
        let a = parse_args(
            args,
            &["file", "text", "digest", "out", "hash", "tsa-url", "policy"],
            &["include-token-base64"],
        )?;
        let mut inp = open_inputs(&a)?;
        let res = stamp(StampOptions {
            data: inp.data.as_deref(),
            stream: inp.file.as_mut().map(|f| f as &mut dyn Read),
            digest: inp.digest.as_deref(),
            hash_alg: a.get("hash"),
            tsa_url: a.get("tsa-url"),
            policy_oid: a.get("policy"),
            ..Default::default()
        });
        if let (true, Some(der)) = (res.ok, &res.token_der) {
            write_atomic(a.get("out").unwrap_or("token.tst"), der)
                .map_err(|e| fail("io", "output", format!("Cannot write token file: {e}")))?;
        }
        Ok(res)
    })();
    let res = result.unwrap_or_else(|Fail(e)| StampResult::err(1, &e.category, &e.step, e.message));
    println!("{}", res.to_json(include_b64));
    res.exit_code
}

fn run_verify(args: &[String]) -> i32 {
    let result = (|| -> Result<VerifyResult, Fail> {
        let a = parse_args(
            args,
            &[
                "token",
                "file",
                "text",
                "digest",
                "nonce",
                "policy",
                "ca",
                "ocsp-url",
                "crl-url",
                "offline-crl",
            ],
            &["offline", "allow-http", "allow-private-network"],
        )?;
        let token_path = a
            .get("token")
            .ok_or_else(|| fail("usage", "cli", "the following arguments are required: --token"))?;
        let token = read_file(token_path, "token")?;
        let ca = a
            .get("ca")
            .filter(|p| !p.is_empty())
            .map(|p| read_file(p, "CA"))
            .transpose()?;
        let crl = a
            .get("offline-crl")
            .filter(|p| !p.is_empty())
            .map(|p| read_file(p, "CRL"))
            .transpose()?;
        let mut inp = open_inputs(&a)?;
        Ok(verify(VerifyOptions {
            token: Some(&token),
            data: inp.data.as_deref(),
            stream: inp.file.as_mut().map(|f| f as &mut dyn Read),
            digest: inp.digest.as_deref(),
            nonce: a.get("nonce"),
            policy_oid: a.get("policy"),
            ca: ca.as_deref(),
            ocsp_url: a.get("ocsp-url"),
            crl_url: a.get("crl-url"),
            offline_crl: crl.as_deref(),
            offline: a.flag("offline"),
            allow_http: a.flag("allow-http"),
            allow_private_network: a.flag("allow-private-network"),
            ..Default::default()
        }))
    })();
    let res = result.unwrap_or_else(|Fail(e)| VerifyResult::err(1, &e.category, &e.step, e.message));
    println!("{}", res.to_json());
    res.exit_code
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        None => {
            println!(
                "{}",
                VerifyResult::err(1, "usage", "cli", "Subcommand required (stamp or verify)").to_json()
            );
            1
        }
        Some("-h" | "--help" | "help") => {
            eprintln!("Usage: fidelir-tsa-harness <stamp|verify> [options] (see header of main.rs)");
            0
        }
        Some("stamp") => run_stamp(&args[1..]),
        Some("verify") => run_verify(&args[1..]),
        Some(other) => {
            let msg = format!("Unknown subcommand \"{other}\" (expected stamp or verify)");
            println!("{}", VerifyResult::err(1, "usage", "cli", msg).to_json());
            1
        }
    };
    process::exit(code);
}
