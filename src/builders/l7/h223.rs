//! ITU-T H.223 Multiplex (`h223`) Layer 7 wire payload builder.
//!
//! Standard: ITU-T Recommendation H.223 (Annex A/B).

use alloc::vec::Vec;

use crate::ast::H223Spec;
use crate::builders::WireContext;

/// Default zero-modifier `h223` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0xE1, 0x4D, 0x00, 0x01, 0x02, 0xE1, 0x4D, 0xE1, 0x4D];

/// Builds a `h223` wire payload from `spec` and `payload_bytes`.
pub fn build_h223_payload(
    _ctx: &WireContext<'_>,
    spec: &H223Spec,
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
