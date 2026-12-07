//! Transport abstraction and a deterministic recording transport.
//!
//! Adapters never touch the network directly; they hand an [`HttpRequest`] to a [`Transport`].
//! Production uses [`HttpTransport`] (backed by the system `curl` binary, so the crate stays
//! dependency-light and audit-friendly). Tests and CI use [`RecordingHttpTransport`], which
//! replays a pinned transcript and keeps every adapter reproducible without a live network.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::process::Command;

/// An HTTP request an adapter wants to issue. Always `GET` or a read-only JSON-RPC `POST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Fully-qualified URL (never logged with credentials; see [`redact_url`]).
    pub url: String,
    pub method: HttpMethod,
    /// JSON body for JSON-RPC POST calls.
    pub body: Option<String>,
    /// The logical RPC method, used for the read-only allow-list gate.
    pub rpc_method: String,
    /// Request timeout in seconds (never zero, never unbounded).
    pub timeout_secs: u64,
}

impl HttpRequest {
    pub fn get(url: &str, rpc_method: &str) -> Self {
        Self {
            url: url.to_string(),
            method: HttpMethod::Get,
            body: None,
            rpc_method: rpc_method.to_string(),
            timeout_secs: 15,
        }
    }

    pub fn post_json(url: &str, rpc_method: &str, body: String) -> Self {
        Self {
            url: url.to_string(),
            method: HttpMethod::Post,
            body: Some(body),
            rpc_method: rpc_method.to_string(),
            timeout_secs: 15,
        }
    }

    /// Stable identity of the request for transcript replay: (method, url, rpc_method).
    pub fn transcript_key(&self) -> String {
        format!("{}|{}|{}", self.method.as_str(), self.url, self.rpc_method)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}

impl HttpMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// A raw HTTP response plus the wall-clock latency of the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
    pub latency_ms: u64,
}

impl HttpResponse {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Something that can carry out a read-only HTTP request.
pub trait Transport {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, String>;
}

/// Live transport. Invokes `curl` with `--fail-with-body`, a hard timeout, and
/// `--proto =https` so a misconfigured endpoint can never silently downgrade to plaintext.
#[derive(Debug, Clone, Default)]
pub struct HttpTransport {
    pub curl_bin: String,
}

impl HttpTransport {
    pub fn new() -> Self {
        Self::with_curl("curl")
    }

    pub fn with_curl(bin: &str) -> Self {
        Self { curl_bin: bin.to_string() }
    }
}

impl Transport for HttpTransport {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, String> {
        let started = std::time::Instant::now();
        let mut cmd = Command::new(&self.curl_bin);
        cmd.arg("-sS")
            .arg("--fail-with-body")
            .arg("--proto")
            .arg("=https")
            .arg("--max-time")
            .arg(request.timeout_secs.max(1).to_string())
            .arg("-X")
            .arg(request.method.as_str())
            .arg("-H")
            .arg("content-type: application/json")
            .arg("-H")
            .arg("user-agent: qshield-chain/0.1 (read-only monitoring)")
            .arg("--write-out")
            .arg("\n%{http_code}")
            .arg(&request.url);
        if let Some(body) = &request.body {
            cmd.arg("--data-binary").arg(body);
        }
        let output = cmd
            .output()
            .map_err(|e| format!("spawn failed: {e}"))?;
        let latency_ms = started.elapsed().as_millis() as u64;
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let (body, status) = split_status(&stdout);
        if !output.status.success() && status == 0 {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("transport error: {}", stderr.trim()));
        }
        Ok(HttpResponse {
            status,
            body: body.to_string(),
            latency_ms,
        })
    }
}

/// Split curl's `--write-out` trailer: everything before the last newline is the body, the
/// trailing token is the HTTP status code (0 when curl could not reach the endpoint at all).
pub fn split_status(stdout: &str) -> (&str, u16) {
    let trimmed = stdout.trim_end_matches(|c: char| c == '\n' || c == '\r');
    if let Some(idx) = trimmed.rfind('\n') {
        let (body, code) = (&trimmed[..idx], &trimmed[idx + 1..]);
        (body, code.trim().parse::<u16>().unwrap_or(0))
    } else {
        (trimmed, 0)
    }
}

/// Deterministic transcript-backed transport used by tests and CI.
#[derive(Debug, Clone, Default)]
pub struct RecordingHttpTransport {
    responses: RefCell<BTreeMap<String, HttpResponse>>,
    issued: RefCell<Vec<String>>,
}

impl RecordingHttpTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn script(&mut self, request: &HttpRequest, status: u16, body: &str, latency_ms: u64) {
        self.responses.borrow_mut().insert(
            request.transcript_key(),
            HttpResponse {
                status,
                body: body.to_string(),
                latency_ms,
            },
        );
    }

    pub fn issued(&self) -> Vec<String> {
        self.issued.borrow().clone()
    }
}

impl Transport for RecordingHttpTransport {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, String> {
        self.issued.borrow_mut().push(request.transcript_key());
        self.responses
            .borrow()
            .get(&request.transcript_key())
            .cloned()
            .ok_or_else(|| format!("no transcript entry for {}", request.transcript_key()))
    }
}

/// Strip credentials and query strings from a URL before it reaches a log, an alert, or a report.
pub fn redact_url(url: &str) -> String {
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (s, r),
        None => ("https", url),
    };
    let host = rest.split('/').next().unwrap_or(rest);
    format!("{scheme}://{host}/…")
}
