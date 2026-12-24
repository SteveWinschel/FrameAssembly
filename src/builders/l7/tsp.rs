//! BSD Time Synchronization Protocol (timed) (`tsp`) Layer 7 wire payload builder.
//!
//! Standard: BSD timed(8) Time Synchronization Protocol (UDP 525).

use alloc::vec::Vec;

use crate::ast::TspSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tsp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x68, 0x6F, 0x73, 0x74,
    0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `tsp` wire payload from `spec` and `payload_bytes`.
pub fn build_tsp_payload(
    _ctx: &WireContext<'_>,
    spec: &TspSpec<'_>,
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
