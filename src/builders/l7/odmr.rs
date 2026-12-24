//! On-Demand Mail Relay (ODMR) (`odmr`) Layer 7 wire payload builder.
//!
//! Standard: RFC 2645 (<https://datatracker.ietf.org/doc/html/rfc2645>).

use alloc::vec::Vec;

use crate::ast::OdmrSpec;
use crate::builders::WireContext;

/// Default zero-modifier `odmr` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x41, 0x54, 0x52, 0x4E, 0x20, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x74, 0x65, 0x73,
    0x74, 0x0D, 0x0A,
];

/// Builds a `odmr` wire payload from `spec` and `payload_bytes`.
pub fn build_odmr_payload(
    _ctx: &WireContext<'_>,
    spec: &OdmrSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
