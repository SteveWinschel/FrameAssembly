//! Samba Cluster TDB Protocol (`ctdb`) Layer 7 wire payload builder.
//!
//! Standard: Samba CTDB Cluster Messaging Protocol (TCP 4379).

use alloc::vec::Vec;

use crate::ast::CtdbSpec;
use crate::builders::WireContext;

/// Default CTDB ASCII magic (`"CTDB"` little-endian).
pub(crate) const DEFAULT_MAGIC: u32 = 0x4354_4442;

/// Default 24-byte zero trailer preserving the 64-byte verified default body.
pub(crate) const DEFAULT_BODY_TRAILER: &[u8] = &[0x00; 24];

/// Builds a `ctdb` wire payload from `spec` and `payload_bytes`.
pub fn build_ctdb_payload(
    _ctx: &WireContext<'_>,
    spec: &CtdbSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let body_bytes = spec.body.as_deref().unwrap_or(DEFAULT_BODY_TRAILER);
    let length = spec.length.unwrap_or_else(|| {
        if spec.body.is_none() {
            44
        } else {
            u32::try_from(40usize.saturating_add(body_bytes.len())).unwrap_or(40)
        }
    });
    let mut out = Vec::with_capacity(40 + body_bytes.len() + payload_bytes.len());
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&spec.magic.unwrap_or(DEFAULT_MAGIC).to_le_bytes());
    out.extend_from_slice(&spec.version.unwrap_or(1).to_le_bytes());
    out.extend_from_slice(&spec.generation.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.opcode.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.destnode.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.srcnode.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.reqid.unwrap_or(1).to_le_bytes());
    out.extend_from_slice(&spec.immediate.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.dbid.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(body_bytes);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
