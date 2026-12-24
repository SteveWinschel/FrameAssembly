//! ACME Certificate Automation (`acme`) Layer 7 wire payload builder.
//!
//! Standard: RFC 8555 (<https://datatracker.ietf.org/doc/html/rfc8555>).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::AcmeSpec;
use crate::builders::WireContext;

/// Default JWS request JSON body.
const DEFAULT_JWS: &str = r#"{"protected":"e30","payload":"e30","signature":"AAAA"}"#;

/// Returns a short HTTP reason phrase for common ACME status codes.
fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "OK",
    }
}

/// Builds an `acme` wire payload from `spec` and `payload_bytes`.
pub fn build_acme_payload(
    _ctx: &WireContext<'_>,
    spec: &AcmeSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let status = spec.status.unwrap_or(0);
    let jws_body = match spec.jwsbody {
        Some(raw) => crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)),
        None => String::from(DEFAULT_JWS),
    };
    let nonce = spec.nonce.unwrap_or("");
    let mut head = String::new();
    if status != 0 {
        let _ = write!(head, "HTTP/1.1 {status} {}\r\n", status_reason(status));
        if !nonce.is_empty() {
            let _ = write!(head, "Replay-Nonce: {nonce}\r\n");
        }
        let _ = write!(
            head,
            "Content-Type: application/jose+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            jws_body.len()
        );
    } else {
        let method = spec.method.unwrap_or("POST");
        let endpoint = spec.endpoint.unwrap_or("new-order");
        let host = spec.hosthdr.unwrap_or("ca.example.test");
        let path = if endpoint.starts_with('/') {
            String::from(endpoint)
        } else {
            format!("/acme/{endpoint}")
        };
        let _ = write!(head, "{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
        if !nonce.is_empty() {
            let _ = write!(head, "Replay-Nonce: {nonce}\r\n");
        }
        if method == "POST" {
            let _ = write!(
                head,
                "Content-Type: application/jose+json\r\nContent-Length: {}\r\n",
                jws_body.len()
            );
        }
        head.push_str("Connection: close\r\n\r\n");
    }
    let mut out = Vec::with_capacity(head.len() + jws_body.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    if status != 0 || spec.method.unwrap_or("POST") == "POST" {
        out.extend_from_slice(jws_body.as_bytes());
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
