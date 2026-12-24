//! Project Haystack 4 HTTP API (`haystack`) Layer 7 wire payload builder.
//!
//! Standard: Project Haystack 4 Spec (<https://project-haystack.org/doc/docHaystack/HttpApi>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::HaystackSpec;
use crate::builders::WireContext;

/// Builds a `haystack` wire payload from `spec` and `payload_bytes`.
pub fn build_haystack_payload(
    _ctx: &WireContext<'_>,
    spec: &HaystackSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let status = spec.status.unwrap_or(0);
    let zinc = match spec.zincbody {
        Some(raw) if !raw.is_empty() => {
            crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
        }
        _ => alloc::format!(
            "ver:\"{}\"\nfilter\n\"{}\"\n",
            spec.hver.unwrap_or("3.0"),
            spec.expr.unwrap_or("point and temp")
        ),
    };
    let mut head = String::new();
    if status != 0 {
        let _ = write!(
            head,
            "HTTP/1.1 {status} OK\r\nContent-Type: text/zinc\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            zinc.len()
        );
    } else {
        let method = spec.method.unwrap_or("POST");
        let uri = match spec.uri {
            Some(u) => String::from(u),
            None => alloc::format!("/haystack/{}", spec.op.unwrap_or("read")),
        };
        let host = spec.hosthdr.unwrap_or("bms.example.test");
        let _ = write!(
            head,
            "{method} {uri} HTTP/1.1\r\nHost: {host}\r\nContent-Type: text/zinc\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            zinc.len()
        );
    }
    let mut out = Vec::with_capacity(head.len() + zinc.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(zinc.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
