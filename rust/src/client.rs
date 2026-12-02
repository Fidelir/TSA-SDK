//! Embeddable RFC 3161 timestamping client (stateless, in-memory, no console output).

use std::io::Read;
use std::time::Duration;

use subtle::ConstantTimeEq;

use crate::asn1::*;
use crate::config::*;
use crate::models::StampResult;
use crate::transport::{is_http_url, Net, Transport};
use crate::verifier::{find_signer, input_count, normalize_timeout, parse_token, verify_cms_signature, TstView};

/// Options for [`stamp`]. Exactly one of `data` / `stream` / `digest` is required.
#[derive(Default)]
pub struct StampOptions<'a> {
    pub data: Option<&'a [u8]>,
    /// Read to EOF; never closed by the SDK.
    pub stream: Option<&'a mut dyn Read>,
    /// Precomputed digest; its length must match `hash_alg`.
    pub digest: Option<&'a [u8]>,
    /// "sha256" (default) | "sha384" | "sha512".
    pub hash_alg: Option<&'a str>,
    /// Default [`DEFAULT_TSA_URL`].
    pub tsa_url: Option<&'a str>,
    /// Default [`DEFAULT_POLICY_OID`].
    pub policy_oid: Option<&'a str>,
    /// Default [`DEFAULT_TIMEOUT`].
    pub timeout: Option<Duration>,
    /// Default [`crate::default_transport`].
    pub transport: Option<&'a Transport<'a>>,
}

fn rejection_message(status: &str, r: &TimeStampResp) -> String {
    let fail = if r.fail_info.is_empty() {
        "none".to_string()
    } else {
        r.fail_info.join(",")
    };
    let text = if r.status_text.is_empty() {
        "none".to_string()
    } else {
        r.status_text.join("; ")
    };
    format!("TSA rejected request: status={status}, failInfo={fail}, statusString={text}")
}

/// Requests an RFC 3161 TimeStampToken; on success the DER token is in `StampResult::token_der`.
/// Never touches the filesystem, never prints, and never panics on hostile input.
pub fn stamp(opts: StampOptions) -> StampResult {
    let StampOptions {
        data,
        stream,
        digest,
        hash_alg,
        tsa_url,
        policy_oid,
        timeout,
        transport,
    } = opts;
    let fail = |exit: i32, category: &str, step: &str, msg: String, status: Option<String>| {
        let mut r = StampResult::err(exit, category, step, msg);
        r.status = status;
        r
    };
    if input_count(data.is_some(), stream.is_some(), digest.is_some()) != 1 {
        return fail(
            1,
            "usage",
            "input",
            "Specify exactly one of data, stream, or digest".into(),
            None,
        );
    }
    let alg = hash_alg.unwrap_or("sha256");
    let Some(h) = Hash::by_name(alg) else {
        return fail(
            1,
            "usage",
            "input",
            format!("Unsupported hash algorithm: {alg} (use sha256, sha384, or sha512)"),
            None,
        );
    };
    if let Some(d) = digest {
        if d.len() != h.size() {
            return fail(
                1,
                "usage",
                "input",
                format!(
                    "Digest length {} does not match {} ({} bytes)",
                    d.len(),
                    h.label(),
                    h.size()
                ),
                None,
            );
        }
    }
    let tsa_url = tsa_url.unwrap_or(DEFAULT_TSA_URL);
    if !is_http_url(tsa_url) {
        return fail(
            1,
            "usage",
            "input",
            "Invalid tsaUrl: unsupported URL scheme".into(),
            None,
        );
    }
    let timeout = match normalize_timeout(timeout) {
        Ok(t) => t,
        Err(e) => return fail(1, "usage", "input", e, None),
    };
    let policy = policy_oid.unwrap_or(DEFAULT_POLICY_OID);
    let policy_der = match enc_oid(policy) {
        Ok(d) => d,
        Err(e) => {
            return fail(
                1,
                "usage",
                "input",
                format!("Invalid request parameters (policy OID '{policy}'?): {e}"),
                None,
            )
        }
    };

    let message_digest = match hash_input(data, stream, digest, h) {
        Ok(d) => d,
        Err(e) => return fail(1, "io", "input", format!("Cannot read input stream: {e}"), None),
    };

    let mut rnd = [0u8; 8];
    if let Err(e) = getrandom::getrandom(&mut rnd) {
        return fail(1, "io", "input", format!("Cannot generate nonce: {e}"), None);
    }
    rnd[0] = (rnd[0] & 0x7f) | 0x40;
    let nonce_hex = hex::encode(rnd);

    let hash_alg_id = seq(&[&enc_oid(h.oid()).unwrap_or_default(), &[0x05, 0x00]]);
    let imprint = seq(&[&hash_alg_id, &tlv(0x04, &message_digest)]);
    let req = seq(&[
        &[0x02, 0x01, 0x01],
        &imprint,
        &policy_der,
        &enc_uint(&rnd),
        &[0x01, 0x01, 0xff],
    ]);

    let net = Net {
        allow_http: false,
        allow_private_network: false,
        timeout,
        transport,
    };
    let resp_der = match net.fetch(
        "POST",
        tsa_url,
        MAX_HTTP_BYTES,
        Some(&req),
        Some("application/timestamp-query"),
    ) {
        Ok(r) => r,
        Err(e) => return fail(1, "transport", "http", format!("TSA HTTP request failed: {e}"), None),
    };

    if let Err(e) = assert_strict_der(&resp_der) {
        return fail(
            2,
            "verification",
            "response",
            format!("Invalid TSA response: {}", e.0),
            None,
        );
    }
    let resp = match parse_time_stamp_resp(&resp_der) {
        Ok(r) => r,
        Err(e) => {
            return fail(
                2,
                "verification",
                "response",
                format!("Malformed TimeStampResp: {}", e.0),
                None,
            )
        }
    };
    let status = pki_status_name(resp.status);
    if resp.status != 0 && resp.status != 1 {
        return fail(
            2,
            "verification",
            "response",
            rejection_message(&status, &resp),
            Some(status),
        );
    }
    let invalid = |e: VErr| {
        fail(
            2,
            "verification",
            "response",
            format!("Invalid TSA response: {}", e.0),
            Some(status.clone()),
        )
    };

    let pt = match parse_token(&resp_der) {
        Ok(p) => p,
        Err(e) => return invalid(e),
    };
    let TstView { si, tst } = pt.view();
    if let Err(e) = find_signer(&pt, &si).and_then(|signer| verify_cms_signature(&pt, &si, signer)) {
        return invalid(e);
    }
    let nonce_ok = tst.nonce.is_some_and(|n| {
        let (neg, mag) = int_canon(n);
        !neg && mag == rnd
    });
    if !nonce_ok {
        let got = tst.nonce.map(int_hex).unwrap_or_else(|| "none".into());
        return invalid(verr!("Nonce mismatch: expected={nonce_hex} got={got}"));
    }
    if tst.policy != policy {
        return invalid(verr!("Policy mismatch: expected={policy} got={}", tst.policy));
    }
    if tst.imprint_alg != h.oid()
        || tst.hashed_message.len() != message_digest.len()
        || !bool::from(tst.hashed_message.ct_eq(&message_digest))
    {
        return invalid(verr!("messageImprint mismatch in TSA response"));
    }

    StampResult {
        ok: true,
        exit_code: 0,
        status: Some(status.clone()),
        policy: Some(tst.policy.clone()),
        hash_algorithm: Some(h.label().into()),
        imprint: Some(hex::encode(&message_digest)),
        nonce: Some(nonce_hex),
        serial: Some(int_hex(tst.serial)),
        gen_time: Some(tst.gen_time.fmt_millis()),
        accuracy: Some(format_accuracy(&tst.accuracy)),
        token_size: pt.token_der.len(),
        token_der: Some(pt.token_der.clone()),
        error: None,
    }
}
