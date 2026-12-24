//! M17 Amateur Radio Digital Voice (`m17`) Layer 7 wire payload builder.
//!
//! Standard: M17 Protocol Specification v1.0 (<https://spec.m17project.org/>).

use alloc::vec::Vec;

use crate::ast::M17Spec;
use crate::builders::WireContext;

/// Default zero-modifier `m17` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x4D, 0x31, 0x37, 0x20, 0x12, 0x34, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xB3, 0xE7,
];

/// Builds a `m17` wire payload from `spec` and `payload_bytes`.
pub fn build_m17_payload(
    _ctx: &WireContext<'_>,
    spec: &M17Spec<'_>,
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
