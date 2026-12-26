//! CAST Client Control Protocol (`cast`) Layer 7 wire payload builder.
//!
//! Standard: Open CAST Client Control Protocol (TCP 4224).

use alloc::vec::Vec;

use crate::ast::CastSpec;
use crate::builders::WireContext;

/// Builds a `cast` wire payload from `spec` and `payload_bytes`.
pub fn build_cast_payload(
    _ctx: &WireContext<'_>,
    spec: &CastSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let body_bytes = spec.body.as_deref().unwrap_or(&[]);
    let datalen = spec
        .datalen
        .unwrap_or_else(|| u32::try_from(8usize.saturating_add(body_bytes.len())).unwrap_or(8));
    let mut out = Vec::with_capacity(16 + body_bytes.len() + payload_bytes.len());
    out.extend_from_slice(&datalen.to_le_bytes());
    out.extend_from_slice(&spec.marker.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.msgid.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.version.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(body_bytes);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
