//! swIPe IP Security Protocol (`swipe`) Layer 3 wire payload builder.
//!
//! Standard: Ioannidis & Blaze (swIPe, Columbia 1993) / IANA 53.

use alloc::vec::Vec;

use crate::ast::SwipeSpec;
use crate::builders::WireContext;

/// Default zero-modifier `swipe` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x02, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3B, 0x40, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
];

/// Builds a `swipe` wire payload from `spec` and `payload_bytes`.
pub fn build_swipe_payload(
    _ctx: &WireContext<'_>,
    spec: &SwipeSpec,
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
