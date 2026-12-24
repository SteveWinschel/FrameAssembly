//! Enrollment over Secure Transport (EST) (`est`) Layer 7 wire payload builder.
//!
//! Standard: RFC 7030 (<https://datatracker.ietf.org/doc/html/rfc7030>).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::EstSpec;
use crate::builders::WireContext;

/// Builds an `est` wire payload from `spec` and `payload_bytes`.
pub fn build_est_payload(
    _ctx: &WireContext<'_>,
    spec: &EstSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let status = spec.status.unwrap_or(0);
    let body_text = match spec.body {
        Some(raw) => crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)),
        None => String::new(),
    };
    let ctype = spec.contenttype.unwrap_or("");
    let mut head = String::new();
    if status != 0 {
        let _ = write!(head, "HTTP/1.1 {status} OK\r\n");
        if !ctype.is_empty() {
            let _ = write!(head, "Content-Type: {ctype}\r\n");
        }
        if !body_text.is_empty() {
            let _ = write!(head, "Content-Length: {}\r\n", body_text.len());
        }
        head.push_str("Connection: close\r\n\r\n");
    } else {
        let method = spec.method.unwrap_or("GET");
        let op = spec.op.unwrap_or("cacerts");
        let label = spec.label.unwrap_or("");
        let uri = if label.is_empty() {
            format!("/.well-known/est/{op}")
        } else {
            format!("/.well-known/est/{label}/{op}")
        };
        let host = spec.hosthdr.unwrap_or("est.example.test");
        let _ = write!(head, "{method} {uri} HTTP/1.1\r\nHost: {host}\r\n");
        if !ctype.is_empty() {
            let _ = write!(head, "Content-Type: {ctype}\r\n");
        }
        if !body_text.is_empty() {
            let _ = write!(head, "Content-Length: {}\r\n", body_text.len());
        }
        head.push_str("Connection: close\r\n\r\n");
    }
    let mut out = Vec::with_capacity(head.len() + body_text.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body_text.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
