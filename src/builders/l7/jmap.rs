//! JSON Meta Application Protocol (JMAP) (`jmap`) Layer 7 wire payload builder.
//!
//! Standard: RFC 8620 (<https://datatracker.ietf.org/doc/html/rfc8620>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::JmapSpec;
use crate::builders::WireContext;

/// Builds a `jmap` wire payload from `spec` and `payload_bytes`.
pub fn build_jmap_payload(
    _ctx: &WireContext<'_>,
    spec: &JmapSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let status = spec.status.unwrap_or(0);
    let json = match spec.body {
        Some(raw) if !raw.is_empty() => {
            crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
        }
        _ => alloc::format!(
            "{{\"using\":[\"{}\"],\"methodCalls\":[[\"{}\",{{}},\"{}\"]]}}",
            spec.using.unwrap_or("urn:ietf:params:jmap:core"),
            spec.callname.unwrap_or("Core/echo"),
            spec.callid.unwrap_or("c1"),
        ),
    };
    let mut head = String::new();
    if status != 0 {
        let _ = write!(
            head,
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            json.len()
        );
    } else {
        let method = spec.method.unwrap_or("POST");
        let uri = spec.uri.unwrap_or("/jmap/");
        let host = spec.hosthdr.unwrap_or("jmap.example.test");
        let _ = write!(
            head,
            "{method} {uri} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            json.len()
        );
    }
    let mut out = Vec::with_capacity(head.len() + json.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(json.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
