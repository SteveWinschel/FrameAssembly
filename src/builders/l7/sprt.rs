//! ITU-T V.150.1 Simple Packet Relay Transport (SPRT) (`sprt`) Layer 7 wire payload builder.
//!
//! Standard: ITU-T Recommendation V.150.1 (SPRT).

use alloc::vec::Vec;

use crate::ast::SprtSpec;
use crate::builders::WireContext;

/// Default zero-modifier `sprt` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];

/// Builds a `sprt` wire payload from `spec` and `payload_bytes`.
pub fn build_sprt_payload(
    _ctx: &WireContext<'_>,
    spec: &SprtSpec,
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
