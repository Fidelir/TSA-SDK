//! Structured result models and canonical cross-language JSON serialization.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorInfo {
    pub category: String, // "usage" | "io" | "transport" | "verification"
    pub step: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationInfo {
    pub method: String, // "ocsp" | "crl"
    pub status: String, // "good" | "revoked" | "unknown"
    pub source: String,
    pub this_update: Option<String>,
    pub next_update: Option<String>,
    pub fallback_used: bool,
}

#[derive(Debug, Clone)]
pub struct StampResult {
    pub ok: bool,
    pub exit_code: i32,
    pub status: Option<String>,
    pub policy: Option<String>,
    pub hash_algorithm: Option<String>,
    pub imprint: Option<String>,
    pub nonce: Option<String>,
    pub serial: Option<String>,
    pub gen_time: Option<String>,
    pub accuracy: Option<String>,
    pub token_size: usize,
    pub token_der: Option<Vec<u8>>,
    pub error: Option<ErrorInfo>,
}

impl StampResult {
    pub fn err(exit_code: i32, category: &str, step: &str, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            exit_code,
            status: None,
            policy: None,
            hash_algorithm: None,
            imprint: None,
            nonce: None,
            serial: None,
            gen_time: None,
            accuracy: None,
            token_size: 0,
            token_der: None,
            error: Some(ErrorInfo {
                category: category.to_string(),
                step: step.to_string(),
                message: message.into(),
            }),
        }
    }

    pub fn to_json(&self, include_token_base64: bool) -> String {
        let mut fields = Vec::with_capacity(15);
        fields.push(format!("  \"ok\": {}", self.ok));
        fields.push(format!("  \"exitCode\": {}", self.exit_code));
        fields.push(format!("  \"status\": {}", json_opt_str(self.status.as_deref())));
        fields.push(format!("  \"policy\": {}", json_opt_str(self.policy.as_deref())));
        fields.push(format!(
            "  \"hashAlgorithm\": {}",
            json_opt_str(self.hash_algorithm.as_deref())
        ));
        fields.push(format!("  \"imprint\": {}", json_opt_str(self.imprint.as_deref())));
        fields.push(format!("  \"nonce\": {}", json_opt_str(self.nonce.as_deref())));
        fields.push(format!("  \"serial\": {}", json_opt_str(self.serial.as_deref())));
        fields.push(format!("  \"genTime\": {}", json_opt_str(self.gen_time.as_deref())));
        fields.push(format!("  \"accuracy\": {}", json_opt_str(self.accuracy.as_deref())));
        fields.push(format!("  \"tokenSize\": {}", self.token_size));
        fields.push(format!("  \"error\": {}", json_opt_error(self.error.as_ref())));
        if include_token_base64 {
            if let Some(der) = &self.token_der {
                fields.push(format!("  \"tokenBase64\": {}", json_str(&base64_encode(der))));
            }
        }
        format!("{{\n{}\n}}", fields.join(",\n"))
    }
}

#[derive(Debug, Clone)]
pub struct VerifyResult {
    pub valid: bool,
    pub exit_code: i32,
    pub serial: Option<String>,
    pub gen_time: Option<String>,
    pub policy: Option<String>,
    pub hash_algorithm: Option<String>,
    pub imprint: Option<String>,
    pub nonce: Option<String>,
    pub chain_length: Option<usize>,
    pub root_subject: Option<String>,
    pub revocation: Option<RevocationInfo>,
    /// Executed checks in execution order.
    pub checks: Vec<(String, CheckResult)>,
    pub warnings: Vec<String>,
    pub error: Option<ErrorInfo>,
}

impl VerifyResult {
    pub fn empty(exit_code: i32) -> Self {
        Self {
            valid: false,
            exit_code,
            serial: None,
            gen_time: None,
            policy: None,
            hash_algorithm: None,
            imprint: None,
            nonce: None,
            chain_length: None,
            root_subject: None,
            revocation: None,
            checks: Vec::new(),
            warnings: Vec::new(),
            error: None,
        }
    }

    pub fn err(exit_code: i32, category: &str, step: &str, message: impl Into<String>) -> Self {
        let mut r = Self::empty(exit_code);
        r.error = Some(ErrorInfo {
            category: category.to_string(),
            step: step.to_string(),
            message: message.into(),
        });
        r
    }

    pub fn to_json(&self) -> String {
        let mut fields = Vec::with_capacity(14);
        fields.push(format!("  \"valid\": {}", self.valid));
        fields.push(format!("  \"exitCode\": {}", self.exit_code));
        fields.push(format!("  \"serial\": {}", json_opt_str(self.serial.as_deref())));
        fields.push(format!("  \"genTime\": {}", json_opt_str(self.gen_time.as_deref())));
        fields.push(format!("  \"policy\": {}", json_opt_str(self.policy.as_deref())));
        fields.push(format!(
            "  \"hashAlgorithm\": {}",
            json_opt_str(self.hash_algorithm.as_deref())
        ));
        fields.push(format!("  \"imprint\": {}", json_opt_str(self.imprint.as_deref())));
        fields.push(format!("  \"nonce\": {}", json_opt_str(self.nonce.as_deref())));
        fields.push(format!(
            "  \"chainLength\": {}",
            match self.chain_length {
                Some(n) => n.to_string(),
                None => "null".to_string(),
            }
        ));
        fields.push(format!(
            "  \"rootSubject\": {}",
            json_opt_str(self.root_subject.as_deref())
        ));
        fields.push(format!(
            "  \"revocation\": {}",
            json_opt_revocation(self.revocation.as_ref())
        ));
        fields.push(format!("  \"checks\": {}", json_checks(&self.checks)));
        fields.push(format!("  \"warnings\": {}", json_str_vec(&self.warnings)));
        fields.push(format!("  \"error\": {}", json_opt_error(self.error.as_ref())));
        format!("{{\n{}\n}}", fields.join(",\n"))
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_str(s: Option<&str>) -> String {
    match s {
        Some(v) => json_str(v),
        None => "null".to_string(),
    }
}

fn json_opt_error(err: Option<&ErrorInfo>) -> String {
    match err {
        None => "null".to_string(),
        Some(e) => format!(
            "{{\n    \"category\": {},\n    \"step\": {},\n    \"message\": {}\n  }}",
            json_str(&e.category),
            json_str(&e.step),
            json_str(&e.message)
        ),
    }
}

fn json_opt_revocation(rev: Option<&RevocationInfo>) -> String {
    match rev {
        None => "null".to_string(),
        Some(r) => format!(
            "{{\n    \"method\": {},\n    \"status\": {},\n    \"source\": {},\n    \"thisUpdate\": {},\n    \"nextUpdate\": {},\n    \"fallbackUsed\": {}\n  }}",
            json_str(&r.method),
            json_str(&r.status),
            json_str(&r.source),
            json_opt_str(r.this_update.as_deref()),
            json_opt_str(r.next_update.as_deref()),
            r.fallback_used
        ),
    }
}

fn json_checks(checks: &[(String, CheckResult)]) -> String {
    if checks.is_empty() {
        return "{}".to_string();
    }
    let entries: Vec<String> = checks
        .iter()
        .map(|(k, c)| {
            format!(
                "    {}: {{\n      \"passed\": {},\n      \"detail\": {}\n    }}",
                json_str(k),
                c.passed,
                json_str(&c.detail)
            )
        })
        .collect();
    format!("{{\n{}\n  }}", entries.join(",\n"))
}

fn json_str_vec(items: &[String]) -> String {
    if items.is_empty() {
        return "[]".to_string();
    }
    let inner: Vec<String> = items.iter().map(|s| format!("    {}", json_str(s))).collect();
    format!("[\n{}\n  ]", inner.join(",\n"))
}

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i] as u32;
        let b1 = if i + 1 < data.len() { data[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < data.len() {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < data.len() {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}
