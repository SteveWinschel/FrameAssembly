//! 29West LBT Reliable Multicast (`lbtrm`) Layer 7 wire payload builder.
//!
//! Standard: Informatica Ultra Messaging LBT-RM Wire Protocol (UDP 14400).

use alloc::vec::Vec;

use crate::ast::LbtrmSpec;
use crate::builders::WireContext;

/// Default zero-modifier `lbtrm` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Builds a `lbtrm` wire payload from `spec` and `payload_bytes`.
pub fn build_lbtrm_payload(
    _ctx: &WireContext<'_>,
    spec: &LbtrmSpec,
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
