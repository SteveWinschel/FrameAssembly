//! Data Validation & Certification Server (DVCS) (`dvcs`) Layer 7 wire payload builder.
//!
//! Standard: RFC 3029 (<https://datatracker.ietf.org/doc/html/rfc3029>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::DvcsSpec;
use crate::builders::WireContext;

/// Default DER DVCSRequest bytes.
pub(crate) const DEFAULT_DER: &[u8] = &[0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00];

/// Builds a `dvcs` wire payload from `spec` and `payload_bytes`.
pub fn build_dvcs_payload(
    _ctx: &WireContext<'_>,
    spec: &DvcsSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let status = spec.status.unwrap_or(0);
    let der = spec.reqder.as_deref().unwrap_or(DEFAULT_DER);
    let mut head = String::new();
    if status != 0 {
        let _ = write!(
            head,
            "HTTP/1.1 {status} OK\r\nContent-Type: application/dvcs\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            der.len()
        );
    } else {
        let method = spec.method.unwrap_or("POST");
        let uri = spec.uri.unwrap_or("/dvcs");
        let host = spec.hosthdr.unwrap_or("dvcs.example.test");
        let _ = write!(
            head,
            "{method} {uri} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dvcs\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            der.len()
        );
    }
    let mut out = Vec::with_capacity(head.len() + der.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(der);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
