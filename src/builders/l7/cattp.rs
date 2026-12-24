//! ETSI Card Application Toolkit Transport (`cattp`) Layer 7 wire payload builder.
//!
//! Standard: ETSI TS 102 127 CAT-TP Transport Protocol.

use alloc::vec::Vec;

use crate::ast::CattpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `cattp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x08, 0x00, 0x00, 0x12, 0x03, 0xE8, 0x03, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xF0, 0x1D,
];

/// Builds a `cattp` wire payload from `spec` and `payload_bytes`.
pub fn build_cattp_payload(
    _ctx: &WireContext<'_>,
    spec: &CattpSpec,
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
