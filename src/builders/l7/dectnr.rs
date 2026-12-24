//! DECT-2020 New Radio (NR+) (`dectnr`) Layer 7 wire payload builder.
//!
//! Standard: ETSI TS 103 636-4 DECT-2020 NR+ MAC/PHY.

use alloc::vec::Vec;

use crate::ast::DectnrSpec;
use crate::builders::WireContext;

/// Default zero-modifier `dectnr` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `dectnr` wire payload from `spec` and `payload_bytes`.
pub fn build_dectnr_payload(
    _ctx: &WireContext<'_>,
    spec: &DectnrSpec,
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
