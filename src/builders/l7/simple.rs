//! NATO STANAG 5602 SIMPLE (`simple`) Layer 7 wire payload builder.
//!
//! Standard: NATO STANAG 5602 (Standard Interface for Multiple Platform Link Evaluation).

use alloc::vec::Vec;

use crate::ast::SimpleSpec;
use crate::builders::WireContext;

/// Default zero-modifier `simple` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x49, 0x36, 0x10, 0x00, 0x01, 0x00, 0x01, 0x01, 0x02, 0x01, 0x07, 0x02, 0x00, 0x00, 0x9E, 0x00,
];

/// Builds a `simple` wire payload from `spec` and `payload_bytes`.
pub fn build_simple_payload(
    _ctx: &WireContext<'_>,
    spec: &SimpleSpec,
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
