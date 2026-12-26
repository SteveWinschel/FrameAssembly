//! Spartan Protocol (`spartan`) Layer 7 wire payload builder.
//!
//! Standard: Spartan Protocol Specification (<https://spartan.mozz.us/>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::SpartanSpec;
use crate::builders::WireContext;

/// Default zero-modifier `spartan` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x74, 0x65, 0x73, 0x74, 0x20, 0x2F, 0x20, 0x30,
    0x0D, 0x0A,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `spartan` wire payload from `spec` and `payload_bytes`.
pub fn build_spartan_payload(
    _ctx: &WireContext<'_>,
    spec: &SpartanSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SpartanSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let body = spec.body.map(dec).unwrap_or_default();
    let mut head = String::with_capacity(64);
    if let Some(status) = spec.status {
        let meta = spec.meta.map(dec).unwrap_or_default();
        let _ = write!(head, "{status} {meta}\r\n");
    } else {
        let hosthdr = spec
            .hosthdr
            .map(dec)
            .unwrap_or_else(|| String::from("example.test"));
        let path = spec.path.map(dec).unwrap_or_else(|| String::from("/"));
        let clen = spec
            .contentlen
            .unwrap_or_else(|| u32::try_from(body.len()).unwrap_or(u32::MAX));
        let _ = write!(head, "{hosthdr} {path} {clen}\r\n");
    }

    let mut out = Vec::with_capacity(head.len() + body.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
