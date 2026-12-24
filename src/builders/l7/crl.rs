//! X.509 Certificate Revocation List (HTTP CRL) (`crl`) Layer 7 wire payload builder.
//!
//! Standard: RFC 5280 §5 (<https://datatracker.ietf.org/doc/html/rfc5280>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::CrlSpec;
use crate::builders::WireContext;

/// Builds a `crl` wire payload from `spec` and `payload_bytes`.
pub fn build_crl_payload(
    _ctx: &WireContext<'_>,
    spec: &CrlSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let status = spec.status.unwrap_or(0);
    let der = spec.crlder.as_deref().unwrap_or(&[]);
    let mut head = String::new();
    if status != 0 {
        let _ = write!(
            head,
            "HTTP/1.1 {status} OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            der.len()
        );
    } else {
        let method = spec.method.unwrap_or("GET");
        let uri = spec.uri.unwrap_or("/ca/root.crl");
        let host = spec.hosthdr.unwrap_or("crl.example.test");
        let _ = write!(
            head,
            "{method} {uri} HTTP/1.1\r\nHost: {host}\r\nAccept: application/pkix-crl\r\nConnection: close\r\n\r\n"
        );
    }
    let mut out = Vec::with_capacity(head.len() + der.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    if status != 0 {
        out.extend_from_slice(der);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
