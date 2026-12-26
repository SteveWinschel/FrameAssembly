//! Twisted Banana Binary Serialization (`banana`) Layer 7 wire payload builder.
//!
//! Standard: Twisted Spread / Banana Binary Wire Protocol.

use alloc::vec::Vec;

use crate::ast::BananaSpec;
use crate::builders::WireContext;

/// Default base-128 value byte slice.
pub(crate) const DEFAULT_BVAL: &[u8] = &[0x01];

/// Builds a `banana` wire payload from `spec` and `payload_bytes`.
pub fn build_banana_payload(
    _ctx: &WireContext<'_>,
    spec: &BananaSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let bval = spec.bval.as_deref().unwrap_or(DEFAULT_BVAL);
    let btype = spec.btype.unwrap_or(0x81);
    let mut body = Vec::with_capacity(bval.len() + 1 + payload_bytes.len());
    body.extend_from_slice(bval);
    body.push(btype);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
