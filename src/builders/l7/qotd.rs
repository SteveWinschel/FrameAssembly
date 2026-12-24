//! Quote of the Day (QOTD) (`qotd`) Layer 7 wire payload builder.
//!
//! Standard: RFC 865 (<https://datatracker.ietf.org/doc/html/rfc865>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::QotdSpec;
use crate::builders::WireContext;

/// Default zero-modifier `qotd` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x4B, 0x65, 0x65, 0x70, 0x20, 0x69, 0x74, 0x20, 0x73, 0x69, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x0D,
    0x0A,
];

/// Builds a `qotd` wire payload from `spec` and `payload_bytes`.
pub fn build_qotd_payload(
    _ctx: &WireContext<'_>,
    spec: &QotdSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == QotdSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let raw = spec.quote.unwrap_or("Keep it simple.");
    let quote = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
    let crlf = spec.crlf.unwrap_or(true);
    let mut out = Vec::with_capacity(quote.len() + 2 + payload_bytes.len());
    out.extend_from_slice(quote.as_bytes());
    if crlf {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(payload_bytes);
    out
}
