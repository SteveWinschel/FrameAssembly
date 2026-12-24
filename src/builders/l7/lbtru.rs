//! 29West LBT Reliable Unicast (`lbtru`) Layer 7 wire payload builder.
//!
//! Standard: Informatica Ultra Messaging LBT-RU Wire Protocol (UDP 14360-14389).

use alloc::vec::Vec;

use crate::ast::LbtruSpec;
use crate::builders::WireContext;

/// Default zero-modifier `lbtru` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Builds a `lbtru` wire payload from `spec` and `payload_bytes`.
pub fn build_lbtru_payload(
    _ctx: &WireContext<'_>,
    spec: &LbtruSpec,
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
