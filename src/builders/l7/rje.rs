//! Remote Job Entry (RJE) (`rje`) Layer 7 wire payload builder.
//!
//! Standard: RFC 407 (<https://datatracker.ietf.org/doc/html/rfc407>).

use alloc::vec::Vec;

use crate::ast::RjeSpec;
use crate::builders::WireContext;

/// Default zero-modifier `rje` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x55, 0x53, 0x45, 0x52, 0x20, 0x61, 0x6C, 0x69, 0x63, 0x65, 0x0D, 0x0A,
];

/// Builds a `rje` wire payload from `spec` and `payload_bytes`.
pub fn build_rje_payload(
    _ctx: &WireContext<'_>,
    spec: &RjeSpec<'_>,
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
