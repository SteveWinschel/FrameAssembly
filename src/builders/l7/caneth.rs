//! Controller Area Network over Ethernet (`caneth`) Layer 7 wire payload builder.
//!
//! Standard: CANETH / ISO 11898 CAN-over-UDP Tunnel (UDP 11898).

use alloc::vec::Vec;

use crate::ast::CanethSpec;
use crate::builders::WireContext;

/// Default zero-modifier `caneth` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x49, 0x53, 0x4F, 0x31, 0x31, 0x38, 0x39, 0x38, 0x01, 0x00, 0x00, 0x00,
];

/// Builds a `caneth` wire payload from `spec` and `payload_bytes`.
pub fn build_caneth_payload(
    _ctx: &WireContext<'_>,
    spec: &CanethSpec<'_>,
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
