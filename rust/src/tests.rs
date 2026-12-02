use std::io::Read;
use std::sync::Mutex;
use std::time::Duration;

use crate::asn1::*;
use crate::transport::{blocked_ip, split_url, HttpRequest, Net, TransportError};
use crate::*;

#[test]
fn strict_der_rejects_non_der() {
    let mut deep = vec![0x05, 0x00];
    for _ in 0..40 {
        let mut d = vec![0x30, deep.len() as u8];
        d.extend_from_slice(&deep);
        deep = d;
    }
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (vec![0x30, 0x80, 0x00, 0x00], "indefinite length"),
        (vec![0x04, 0x81, 0x01, 0x00], "non-minimal length"),
        (vec![0x05, 0x00, 0x05, 0x00], "trailing bytes"),
        (vec![0x01, 0x01, 0x01], "invalid BOOLEAN"),
        (vec![0x02, 0x02, 0x00, 0x01], "non-minimal INTEGER"),
        (
            vec![0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01],
            "SET OF not sorted",
        ),
        (vec![0x24, 0x03, 0x04, 0x01, 0x00], "constructed primitive type"),
        (vec![0x30, 0x05, 0x05, 0x00], "truncated"),
        (deep, "nesting too deep"),
    ];
    for (der, reason) in cases {
        let err = assert_strict_der(&der).expect_err(reason);
        assert!(
            err.0.contains(&format!("Non-DER encoding: {reason}")),
            "{reason}: {}",
            err.0
        );
    }
    assert!(assert_strict_der(&[0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]).is_ok());
}

#[test]
fn network_policy() {
    let net = Net {
        allow_http: false,
        allow_private_network: false,
        timeout: Duration::from_secs(1),
        transport: None,
    };
    let cases = [
        ("ftp://example.com/x", Some("unsupported URL scheme")),
        ("file:///etc/passwd", Some("unsupported URL scheme")),
        ("http://93.184.216.34/ca.cer", Some("plain HTTP not allowed")),
        ("https://127.0.0.1/x", Some("non-public address 127.0.0.1")),
        ("https://10.1.2.3/x", Some("non-public address 10.1.2.3")),
        ("https://[::1]/x", Some("non-public address ::1")),
        (
            "https://[::ffff:192.168.1.1]/x",
            Some("non-public address ::ffff:192.168.1.1"),
        ),
        ("https://[fe80::1]/x", Some("non-public address fe80::1")),
        ("https://100.64.0.1/x", Some("non-public address 100.64.0.1")),
        ("https://93.184.216.34/x", None),
    ];
    for (url, want) in cases {
        assert_eq!(net.policy_violation(url).unwrap().as_deref(), want, "{url}");
    }
    let relaxed = Net {
        allow_http: true,
        allow_private_network: true,
        ..net
    };
    assert_eq!(relaxed.policy_violation("http://127.0.0.1/x").unwrap(), None);
    assert!(blocked_ip("198.18.0.1".parse().unwrap()));
    assert!(!blocked_ip("8.8.8.8".parse().unwrap()));
    assert_eq!(
        split_url("HTTPS://User@Host.Example:443/p"),
        Some(("https".into(), "host.example".into()))
    );
}

#[test]
fn pinned_transport_dials_validated_address() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 2048];
        let n = sock.read(&mut buf).unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\npinned").unwrap();
        req
    });
    let data = crate::transport::default_transport(&crate::transport::HttpRequest {
        method: "GET",
        url: &format!("http://pin.test:{port}/x"),
        body: None,
        content_type: None,
        max_bytes: 1024,
        timeout: std::time::Duration::from_secs(5),
        pinned_addrs: Some(vec![format!("127.0.0.1:{port}").parse().unwrap()]),
    })
    .unwrap();
    assert_eq!(data, b"pinned");
    let req = server.join().unwrap();
    assert!(req.contains("Host: pin.test"), "request line/headers: {req}");
}

fn usage_case(opts: VerifyOptions, step: &str) {
    let r = verify(opts);
    let e = r.error.expect("error");
    assert!(!r.valid);
    assert_eq!(r.exit_code, 1, "{}", e.message);
    assert_eq!((e.category.as_str(), e.step.as_str()), ("usage", step), "{}", e.message);
}

#[test]
fn verify_usage_errors() {
    let tok: &[u8] = &[0x30, 0x00];
    usage_case(
        VerifyOptions {
            data: Some(b"x"),
            ..Default::default()
        },
        "input",
    );
    usage_case(
        VerifyOptions {
            token: Some(tok),
            ..Default::default()
        },
        "input",
    );
    usage_case(
        VerifyOptions {
            token: Some(tok),
            data: Some(b"x"),
            digest: Some(&[1]),
            ..Default::default()
        },
        "input",
    );
    usage_case(
        VerifyOptions {
            token: Some(tok),
            data: Some(b""),
            nonce: Some(""),
            ..Default::default()
        },
        "input",
    );
    usage_case(
        VerifyOptions {
            token: Some(tok),
            data: Some(b""),
            nonce: Some("xyz"),
            ..Default::default()
        },
        "input",
    );
    usage_case(
        VerifyOptions {
            token: Some(tok),
            data: Some(b""),
            ocsp_url: Some("file:///x"),
            ..Default::default()
        },
        "input",
    );
    usage_case(
        VerifyOptions {
            token: Some(tok),
            data: Some(b""),
            offline: true,
            ..Default::default()
        },
        "input",
    );
    usage_case(
        VerifyOptions {
            token: Some(tok),
            data: Some(b""),
            timeout: Some(Duration::ZERO),
            ..Default::default()
        },
        "input",
    );
    usage_case(
        VerifyOptions {
            token: Some(tok),
            data: Some(b""),
            ca: Some(b"junk"),
            ..Default::default()
        },
        "trustAnchor",
    );
}

#[test]
fn verify_ca_fetch_transport_error() {
    let failing = |_: &HttpRequest| -> Result<Vec<u8>, TransportError> { Err(TransportError("boom".into())) };
    let r = verify(VerifyOptions {
        token: Some(&[0x30, 0x00]),
        data: Some(b""),
        transport: Some(&failing),
        ..Default::default()
    });
    let e = r.error.unwrap();
    assert_eq!(
        (e.category.as_str(), e.step.as_str(), r.exit_code),
        ("transport", "trustAnchor", 1)
    );
}

fn rejection_response() -> Vec<u8> {
    let texts = seq(&[&tlv(0x0c, b"bad"), &tlv(0x0c, b"worse")]);
    let status_info = seq(&[&[0x02, 0x01, 0x02], &texts, &[0x03, 0x02, 0x02, 0x84]]);
    seq(&[&status_info])
}

#[test]
fn stamp_rejection_message_and_request() {
    let resp = rejection_response();
    let seen = Mutex::new(None);
    let tr = |r: &HttpRequest| -> Result<Vec<u8>, TransportError> {
        *seen.lock().unwrap() = Some((
            r.method.to_string(),
            r.url.to_string(),
            r.content_type.map(str::to_string),
            r.max_bytes,
            r.body.map(<[u8]>::to_vec),
        ));
        Ok(resp.clone())
    };
    let r = stamp(StampOptions {
        data: Some(b"doc"),
        transport: Some(&tr),
        ..Default::default()
    });
    let e = r.error.unwrap();
    assert_eq!(
        e.message,
        "TSA rejected request: status=rejection, failInfo=badAlg,badDataFormat, statusString=bad; worse"
    );
    assert_eq!((r.exit_code, r.status.as_deref()), (2, Some("rejection")));
    let (method, url, ct, max, body) = seen.lock().unwrap().take().unwrap();
    assert_eq!(
        (method.as_str(), url.as_str(), ct.as_deref(), max),
        (
            "POST",
            DEFAULT_TSA_URL,
            Some("application/timestamp-query"),
            2 * 1024 * 1024
        )
    );
    assert!(assert_strict_der(&body.unwrap()).is_ok());
}

struct ErrReader;

impl Read for ErrReader {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("read failed"))
    }
}

#[test]
fn stamp_usage_transport_and_io_errors() {
    let oversize = |r: &HttpRequest| -> Result<Vec<u8>, TransportError> { Ok(vec![0; r.max_bytes + 1]) };
    let cases: Vec<(StampResult, &str, &str)> = vec![
        (stamp(StampOptions::default()), "usage", "input"),
        (
            stamp(StampOptions {
                data: Some(b""),
                hash_alg: Some("md5"),
                ..Default::default()
            }),
            "usage",
            "input",
        ),
        (
            stamp(StampOptions {
                digest: Some(&[1, 2]),
                ..Default::default()
            }),
            "usage",
            "input",
        ),
        (
            stamp(StampOptions {
                data: Some(b""),
                tsa_url: Some("file:///x"),
                ..Default::default()
            }),
            "usage",
            "input",
        ),
        (
            stamp(StampOptions {
                data: Some(b""),
                policy_oid: Some("x.y"),
                ..Default::default()
            }),
            "usage",
            "input",
        ),
        (
            stamp(StampOptions {
                data: Some(b""),
                transport: Some(&oversize),
                ..Default::default()
            }),
            "transport",
            "http",
        ),
        (
            stamp(StampOptions {
                stream: Some(&mut ErrReader),
                ..Default::default()
            }),
            "io",
            "input",
        ),
    ];
    for (r, category, step) in cases {
        let e = r.error.expect("error");
        assert!(!r.ok);
        assert_eq!(
            (e.category.as_str(), e.step.as_str()),
            (category, step),
            "{}",
            e.message
        );
    }
}

#[test]
fn stamp_is_thread_safe() {
    let resp = rejection_response();
    let tr = move |_: &HttpRequest| -> Result<Vec<u8>, TransportError> { Ok(resp.clone()) };
    std::thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| {
                let mut doc: &[u8] = b"doc";
                let r = stamp(StampOptions {
                    stream: Some(&mut doc),
                    transport: Some(&tr),
                    ..Default::default()
                });
                assert_eq!(r.error.unwrap().category, "verification");
            });
        }
    });
}

#[test]
fn rfc4514_rendering() {
    let atv = |oid: &str, v: &[u8]| tlv(0x31, &seq(&[&enc_oid(oid).unwrap(), &tlv(0x0c, v)]));
    let name = seq(&[
        &atv("2.5.4.6", b"MD"),
        &atv("2.5.4.10", b"Fidelir, SRL"),
        &atv("2.5.4.3", b" Root#1 "),
    ]);
    assert_eq!(rfc4514(&name).unwrap(), r"CN=\ Root#1\ ,O=Fidelir\, SRL,C=MD");
}

#[test]
fn integers_and_times() {
    assert_eq!(int_hex(&[0xff]), "-1");
    assert_eq!(int_hex(&[0x00, 0x80]), "80");
    assert_eq!(int_hex(&[0x00]), "0");
    let gt = |s: &str| parse_gen_time(&read_one(&tlv(0x18, s.as_bytes()), "t").unwrap());
    assert_eq!(
        gt("20260102030405.5Z").unwrap().fmt_millis(),
        "2026-01-02T03:04:05.500Z"
    );
    assert!(gt("20260102030405.50Z").is_err());
    assert!(gt("20260230030405Z").is_err());
    assert!(gt("20260102030405").is_err());
}

#[test]
fn checks_serialize_in_execution_order() {
    let mut r = VerifyResult::empty(2);
    r.set_check("structure", true, "a");
    r.set_check("cmsSignature", false, "b");
    let j = r.to_json();
    assert!(j.find("\"structure\"").unwrap() < j.find("\"cmsSignature\"").unwrap());
}
