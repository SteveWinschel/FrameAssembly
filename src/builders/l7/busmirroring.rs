//! AUTOSAR Bus Mirroring Protocol (`busmirroring`) Layer 7 wire payload builder.
//!
//! Standard: AUTOSAR R20-11 Specification of Bus Mirroring (UDP 30511).

use alloc::vec::Vec;

use crate::ast::BusmirroringSpec;
use crate::builders::WireContext;

/// Default zero-modifier `busmirroring` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `busmirroring` wire payload from `spec` and `payload_bytes`.
pub fn build_busmirroring_payload(
    _ctx: &WireContext<'_>,
    spec: &BusmirroringSpec,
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
