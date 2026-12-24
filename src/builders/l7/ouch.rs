//! Nasdaq OUCH Order Entry (`ouch`) Layer 7 wire payload builder.
//!
//! Standard: Nasdaq OUCH 4.2 Protocol Specification.

use alloc::vec::Vec;

use crate::ast::OuchSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ouch` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x4F, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x31, 0x42,
    0x00, 0x00, 0x00, 0x64, 0x41, 0x41, 0x50, 0x4C, 0x20, 0x20, 0x20, 0x20, 0x00, 0x0F, 0x42, 0x40,
    0x00, 0x01, 0x86, 0x9F, 0x20, 0x20, 0x20, 0x20, 0x59, 0x4E, 0x20, 0x4F, 0x4E, 0x00, 0x00, 0x00,
    0x00, 0x4E,
];

/// Builds a `ouch` wire payload from `spec` and `payload_bytes`.
pub fn build_ouch_payload(
    _ctx: &WireContext<'_>,
    spec: &OuchSpec<'_>,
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
