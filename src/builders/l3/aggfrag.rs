//! AGGFRAG / IP-TFS Payload Header (RFC 9347) (`aggfrag`) Layer 3 wire payload builder.
//!
//! Standard: RFC 9347 (IANA 144).

use alloc::vec::Vec;

use crate::ast::AggfragSpec;
use crate::builders::WireContext;

/// Default zero-modifier `aggfrag` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Builds a `aggfrag` wire payload from `spec` and `payload_bytes`.
pub fn build_aggfrag_payload(
    _ctx: &WireContext<'_>,
    spec: &AggfragSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let subtype = spec.subtype.unwrap_or(0);
    let flags = spec.flags.unwrap_or(0);
    let blkoffset = spec.blkoffset.unwrap_or(0);
    let datablock = spec.datablock.as_deref().unwrap_or(&DEFAULT_BODY[4..]);
    let mut body = Vec::with_capacity(4 + datablock.len() + payload_bytes.len());
    body.push(subtype);
    body.push(flags);
    body.extend_from_slice(&blkoffset.to_be_bytes());
    body.extend_from_slice(datablock);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
