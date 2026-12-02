//! Pluggable HTTP transport and the network policy for certificate-embedded URLs (docs/sdk-contract.md §5).

use std::fmt;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use crate::config::USER_AGENT;

/// One HTTP exchange performed by the SDK.
#[derive(Debug, Clone)]
pub struct HttpRequest<'a> {
    pub method: &'a str, // "GET" | "POST"
    pub url: &'a str,
    pub body: Option<&'a [u8]>,
    pub content_type: Option<&'a str>,
    pub max_bytes: usize,
    pub timeout: Duration,
    /// Addresses validated by the network policy for certificate-embedded URLs. When set, the
    /// built-in transport connects to one of these (TLS SNI and Host stay the URL host), so the
    /// DNS answer checked by the policy is the answer used for the connection (no rebinding).
    pub pinned_addrs: Option<Vec<SocketAddr>>,
}

/// A network failure (as opposed to a verification failure).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportError(pub String);

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TransportError {}

/// Performs a request and returns the body of a 200 response. Must fail on any other status, redirect,
/// timeout, or a body longer than `max_bytes`. Plug in proxies, mTLS, or test doubles here.
pub type Transport<'t> = dyn Fn(&HttpRequest) -> Result<Vec<u8>, TransportError> + Send + Sync + 't;

/// Built-in transport: no redirects, no environment proxies, bounded body.
pub fn default_transport(req: &HttpRequest) -> Result<Vec<u8>, TransportError> {
    let mut builder = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(req.timeout)
        .user_agent(USER_AGENT);
    if let Some(pins) = &req.pinned_addrs {
        let pins = pins.clone();
        builder = builder.resolver(move |_: &str| Ok(pins.clone()));
    }
    let agent = builder.build();
    let mut r = agent.request(req.method, req.url);
    if let Some(ct) = req.content_type {
        r = r.set("Content-Type", ct);
    }
    let result = match req.body {
        Some(b) => r.send_bytes(b),
        None => r.call(),
    };
    let resp = match result {
        Ok(resp) => resp,
        Err(ureq::Error::Status(code, _)) => {
            return Err(TransportError(format!(
                "{} {} returned HTTP {}",
                req.method, req.url, code
            )))
        }
        Err(e) => return Err(TransportError(format!("{} {} failed: {}", req.method, req.url, e))),
    };
    if resp.status() != 200 {
        return Err(TransportError(format!(
            "{} {} returned HTTP {}",
            req.method,
            req.url,
            resp.status()
        )));
    }
    let mut data = Vec::new();
    resp.into_reader()
        .take(req.max_bytes as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| {
            TransportError(format!(
                "{} {} failed while reading response: {}",
                req.method, req.url, e
            ))
        })?;
    if data.len() > req.max_bytes {
        return Err(TransportError(format!(
            "{} {} response exceeded {} byte limit",
            req.method, req.url, req.max_bytes
        )));
    }
    Ok(data)
}

pub(crate) struct Net<'a> {
    pub allow_http: bool,
    pub allow_private_network: bool,
    pub timeout: Duration,
    pub transport: Option<&'a Transport<'a>>,
}

impl Net<'_> {
    /// Runs one request through the configured transport, re-checking the size limit.
    pub fn fetch(
        &self,
        method: &str,
        url: &str,
        max_bytes: usize,
        body: Option<&[u8]>,
        content_type: Option<&str>,
    ) -> Result<Vec<u8>, TransportError> {
        let req = HttpRequest {
            method,
            url,
            body,
            content_type,
            max_bytes,
            timeout: self.timeout,
            pinned_addrs: None,
        };
        let data = match self.transport {
            Some(t) => t(&req)?,
            None => default_transport(&req)?,
        };
        if data.len() > max_bytes {
            return Err(TransportError(format!(
                "{method} {url} response exceeded {max_bytes} byte limit"
            )));
        }
        Ok(data)
    }

    /// Runs one request with the policy-validated addresses pinned for the connection.
    pub fn fetch_pinned(
        &self,
        method: &str,
        url: &str,
        max_bytes: usize,
        body: Option<&[u8]>,
        content_type: Option<&str>,
        pinned_addrs: Option<Vec<SocketAddr>>,
    ) -> Result<Vec<u8>, TransportError> {
        let req = HttpRequest {
            method,
            url,
            body,
            content_type,
            max_bytes,
            timeout: self.timeout,
            pinned_addrs,
        };
        let data = match self.transport {
            Some(t) => t(&req)?,
            None => default_transport(&req)?,
        };
        if data.len() > max_bytes {
            return Err(TransportError(format!(
                "{method} {url} response exceeded {max_bytes} byte limit"
            )));
        }
        Ok(data)
    }

    /// The reason a certificate-embedded URL is blocked, or None. DNS failure is a TransportError.
    pub fn policy_violation(&self, url: &str) -> Result<Option<String>, TransportError> {
        Ok(self.policy_check(url)?.0)
    }

    /// (block reason, validated addresses) for a certificate-embedded URL. The addresses are the
    /// DNS answers that passed the policy, carrying the URL port; callers pin them for the fetch.
    /// With allow_private_network the policy is waived and no addresses are pinned.
    pub fn policy_check(&self, url: &str) -> Result<(Option<String>, Option<Vec<SocketAddr>>), TransportError> {
        let Some((scheme, host)) = split_url(url) else {
            return Ok((Some("unsupported URL scheme".into()), None));
        };
        if (scheme != "http" && scheme != "https") || host.is_empty() {
            return Ok((Some("unsupported URL scheme".into()), None));
        }
        if scheme == "http" && !self.allow_http {
            return Ok((Some("plain HTTP not allowed".into()), None));
        }
        if self.allow_private_network {
            return Ok((None, None));
        }
        let port = url_port(url).unwrap_or(if scheme == "https" { 443 } else { 80 });
        let addrs: Vec<IpAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => (host.as_str(), port)
                .to_socket_addrs()
                .map_err(|e| TransportError(format!("cannot resolve host {host}: {e}")))?
                .map(|a| a.ip())
                .collect(),
        };
        for ip in &addrs {
            if blocked_ip(*ip) {
                return Ok((Some(format!("non-public address {ip}")), None));
            }
        }
        Ok((None, Some(addrs.iter().map(|ip| SocketAddr::new(*ip, port)).collect())))
    }
}

/// (lower-case scheme, lower-case host) per RFC 3986 authority syntax.
pub(crate) fn split_url(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once(':')?;
    if scheme.is_empty() || !scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) {
        return None;
    }
    let scheme = scheme.to_ascii_lowercase();
    let Some(after) = rest.strip_prefix("//") else {
        return Some((scheme, String::new()));
    };
    let end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let authority = &after[..end];
    let hostport = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let host = if let Some(v6) = hostport.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    Some((scheme, host.to_ascii_lowercase()))
}

/// Explicit port of a URL authority, if present and valid.
pub(crate) fn url_port(url: &str) -> Option<u16> {
    let rest = url.split_once(':')?.1.strip_prefix("//")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let hostport = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let port = if let Some(v6) = hostport.strip_prefix('[') {
        v6.split_once(']')?.1.strip_prefix(':')?
    } else {
        hostport.rsplit_once(':')?.1
    };
    port.parse().ok()
}

pub(crate) fn is_http_url(url: &str) -> bool {
    matches!(split_url(url), Some((s, h)) if (s == "http" || s == "https") && !h.is_empty())
}

fn blocked_v4(a: Ipv4Addr) -> bool {
    let v = u32::from(a);
    const NETS: [(u32, u32); 11] = [
        (0x0000_0000, 8),
        (0x0a00_0000, 8),
        (0x6440_0000, 10),
        (0x7f00_0000, 8),
        (0xa9fe_0000, 16),
        (0xac10_0000, 12),
        (0xc000_0000, 24),
        (0xc0a8_0000, 16),
        (0xc612_0000, 15),
        (0xe000_0000, 4),
        (0xf000_0000, 4),
    ];
    NETS.iter().any(|&(net, bits)| v >> (32 - bits) == net >> (32 - bits))
}

fn blocked_v6(a: Ipv6Addr) -> bool {
    if let Some(v4) = a.to_ipv4_mapped() {
        return blocked_v4(v4);
    }
    let v = u128::from(a);
    if v == 0 || v == 1 {
        return true;
    }
    const NETS: [(u128, u32); 4] = [
        (0xfc00u128 << 112, 7),
        (0xfe80u128 << 112, 10),
        (0xfec0u128 << 112, 10),
        (0xff00u128 << 112, 8),
    ];
    NETS.iter().any(|&(net, bits)| v >> (128 - bits) == net >> (128 - bits))
}

pub(crate) fn blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => blocked_v4(a),
        IpAddr::V6(a) => blocked_v6(a),
    }
}
