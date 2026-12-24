//! IEEE 1722 Non-Time-Synchronous Control Format (`ntscf`) Layer 2 wire builder.
//!
//! Standard: IEEE 1722-2016 Clause 9.3 (AVTP subtype 0x82).

use alloc::vec::Vec;

use crate::ast::NtscfSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `ntscf` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x82, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `ntscf` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_ntscf_frame(
    ctx: &WireContext<'_>,
    spec: &NtscfSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(seqnum) = spec.seqnum {
        body[3] = seqnum;
    }
    if let Some(sid) = spec.streamid.as_deref() {
        let n = sid.len().min(8);
        body[4..4 + n].copy_from_slice(&sid[..n]);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x22F0,
        &body,
    ))
}
