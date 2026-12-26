//! Active Users (SYSTAT) (`systat`) Layer 7 wire payload builder.
//!
//! Standard: RFC 866 (<https://datatracker.ietf.org/doc/html/rfc866>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::SystatSpec;
use crate::builders::WireContext;

/// Default zero-modifier `systat` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x61, 0x6C, 0x69, 0x63, 0x65, 0x20, 0x20, 0x20, 0x20, 0x70, 0x74, 0x73, 0x2F, 0x30, 0x20, 0x20,
    0x20, 0x31, 0x30, 0x2E, 0x30, 0x2E, 0x30, 0x2E, 0x31, 0x0D, 0x0A,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `systat` wire payload from `spec` and `payload_bytes`.
pub fn build_systat_payload(
    _ctx: &WireContext<'_>,
    spec: &SystatSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SystatSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut text = String::with_capacity(40);
    if let Some(resp) = spec.response.map(dec) {
        let _ = write!(text, "{resp}\r\n");
    } else {
        let user = spec.user.map(dec).unwrap_or_else(|| String::from("alice"));
        let tty = spec.tty.map(dec).unwrap_or_else(|| String::from("pts/0"));
        let _ = write!(text, "{user:<8} {tty:<7} 10.0.0.1\r\n");
    }

    let mut out = Vec::with_capacity(text.len() + payload_bytes.len());
    out.extend_from_slice(text.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
