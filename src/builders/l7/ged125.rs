//! Cisco GED-125 Protocol (`ged125`) Layer 7 wire payload builder.
//!
//! Standard: Cisco ICM GED-125 VRU/PG Interface Specification.

use alloc::vec::Vec;

use crate::ast::Ged125Spec;
use crate::builders::WireContext;

/// Default zero-modifier `ged125` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x01,
];

/// Builds a `ged125` wire payload from `spec` and `payload_bytes`.
pub fn build_ged125_payload(
    _ctx: &WireContext<'_>,
    spec: &Ged125Spec,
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
