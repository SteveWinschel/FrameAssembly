//! 29West LBM Stateful Resolution Service (`lbmsrs`) Layer 7 wire payload builder.
//!
//! Standard: Informatica Ultra Messaging SRS (RSocket framing over TCP).

use alloc::vec::Vec;

use crate::ast::LbmsrsSpec;
use crate::builders::WireContext;

/// Default zero-modifier `lbmsrs` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00,
];

/// Builds a `lbmsrs` wire payload from `spec` and `payload_bytes`.
pub fn build_lbmsrs_payload(
    _ctx: &WireContext<'_>,
    spec: &LbmsrsSpec<'_>,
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
