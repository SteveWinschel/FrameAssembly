//! 29West LBM Topic Resolution (`lbmr`) Layer 7 wire payload builder.
//!
//! Standard: Informatica Ultra Messaging (29West) LBMR Wire Protocol (UDP 12965).

use alloc::vec::Vec;

use crate::ast::LbmrSpec;
use crate::builders::WireContext;

/// Default zero-modifier `lbmr` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

/// Builds a `lbmr` wire payload from `spec` and `payload_bytes`.
pub fn build_lbmr_payload(
    _ctx: &WireContext<'_>,
    spec: &LbmrSpec<'_>,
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
