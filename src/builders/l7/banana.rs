//! Twisted Banana Binary Serialization (`banana`) Layer 7 wire payload builder.
//!
//! Standard: Twisted Spread / Banana Binary Wire Protocol.

use alloc::vec::Vec;

use crate::ast::BananaSpec;
use crate::builders::WireContext;

/// Default zero-modifier `banana` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x01, 0x81];

/// Builds a `banana` wire payload from `spec` and `payload_bytes`.
pub fn build_banana_payload(
    _ctx: &WireContext<'_>,
    spec: &BananaSpec,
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
