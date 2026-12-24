//! Cap'n Proto Stream Framing (`capnp`) Layer 7 wire payload builder.
//!
//! Standard: Cap'n Proto Serialization Encoding (<https://capnproto.org/encoding.html>).

use alloc::vec::Vec;

use crate::ast::CapnpSpec;
use crate::builders::WireContext;

/// Default 8-byte single-word segment payload.
pub(crate) const DEFAULT_SEG_BODY: &[u8] = &[0u8; 8];

/// Builds a `capnp` wire payload from `spec` and `payload_bytes`.
pub fn build_capnp_payload(
    _ctx: &WireContext<'_>,
    spec: &CapnpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let segcount = spec.segcount.unwrap_or(1).max(1);
    let body = spec.body.as_deref().unwrap_or(DEFAULT_SEG_BODY);
    let seg0words = spec
        .seg0words
        .unwrap_or_else(|| u32::try_from(body.len().div_ceil(8)).unwrap_or(1));

    let mut out = Vec::with_capacity(8 + body.len() + payload_bytes.len());
    out.extend_from_slice(&(segcount - 1).to_le_bytes());
    out.extend_from_slice(&seg0words.to_le_bytes());
    out.extend_from_slice(body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
