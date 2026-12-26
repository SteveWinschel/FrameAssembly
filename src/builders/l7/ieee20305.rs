//! IEEE 2030.5 (Smart Energy Profile 2.0) (`ieee20305`) Layer 7 wire payload builder.
//!
//! Standard: IEEE Std 2030.5-2018 (<https://standards.ieee.org/ieee/2030.5/5897/>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Ieee20305Spec;
use crate::builders::WireContext;

/// Builds an `ieee20305` wire payload from `spec` and `payload_bytes`.
pub fn build_ieee20305_payload(
    _ctx: &WireContext<'_>,
    spec: &Ieee20305Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let status = spec.status.unwrap_or(0);
    let mtype = spec.mediatype.unwrap_or("application/sep+xml");
    let body_text = match spec.body {
        Some(raw) => crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)),
        None => String::new(),
    };
    let mut head = String::new();
    if status != 0 {
        let _ = write!(
            head,
            "HTTP/1.1 {status} OK\r\nContent-Type: {mtype}\r\nContent-Length: {}\r\n",
            body_text.len()
        );
    } else {
        let method = spec.method.unwrap_or("GET");
        let uri = spec.uri.unwrap_or("/dcap");
        let host = spec.hosthdr.unwrap_or("der.example.test");
        let _ = write!(
            head,
            "{method} {uri} HTTP/1.1\r\nHost: {host}\r\nAccept: {mtype}\r\n"
        );
        if !body_text.is_empty() {
            let _ = write!(
                head,
                "Content-Type: {mtype}\r\nContent-Length: {}\r\n",
                body_text.len()
            );
        }
    }
    if let Some(sfdi) = spec.sfdi {
        let _ = write!(head, "X-SFDI: {sfdi}\r\n");
    }
    if let Some(pollrate) = spec.pollrate {
        let _ = write!(head, "X-PollRate: {pollrate}\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");
    let mut out = Vec::with_capacity(head.len() + body_text.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body_text.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
