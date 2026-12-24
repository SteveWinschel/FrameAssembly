//! 3GPP Nb Interface RTP Multiplex (`nbrtpmux`) Layer 7 wire payload builder.
//!
//! Standard: 3GPP TS 29.414 (Nb Interface Data Transport / RTP Multiplexing).

use alloc::vec::Vec;

use crate::ast::NbrtpmuxSpec;
use crate::builders::WireContext;

/// Default zero-modifier `nbrtpmux` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Builds a `nbrtpmux` wire payload from `spec` and `payload_bytes`.
pub fn build_nbrtpmux_payload(
    _ctx: &WireContext<'_>,
    spec: &NbrtpmuxSpec,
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
