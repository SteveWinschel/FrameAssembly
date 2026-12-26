//! BeeGFS NetMessage Protocol (`beegfs`) Layer 7 wire payload builder.
//!
//! Standard: BeeGFS Open-Source NetMessage Header (<https://git.beegfs.com/pub/v7>).

use alloc::vec::Vec;

use crate::ast::BeegfsSpec;
use crate::builders::WireContext;

/// Builds a `beegfs` wire payload from `spec` and `payload_bytes`.
pub fn build_beegfs_payload(
    _ctx: &WireContext<'_>,
    spec: &BeegfsSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let body_bytes = spec.body.as_deref().unwrap_or(&[]);
    let msglen = spec
        .msglen
        .unwrap_or_else(|| u32::try_from(16usize.saturating_add(body_bytes.len())).unwrap_or(16));
    let mut out = Vec::with_capacity(16 + body_bytes.len() + payload_bytes.len());
    out.extend_from_slice(&msglen.to_le_bytes());
    out.extend_from_slice(&spec.msgtype.unwrap_or(1).to_le_bytes());
    out.extend_from_slice(&spec.targetid.unwrap_or(0).to_le_bytes());
    out.push(spec.protomaj.unwrap_or(1));
    out.push(spec.flags.unwrap_or(0));
    out.extend_from_slice(&[0x00, 0x00]);
    out.extend_from_slice(&spec.sequence.unwrap_or(1).to_le_bytes());
    out.extend_from_slice(body_bytes);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
