//! MIT Roofnet Mesh Protocol (0x0641..0x0645) (`roofnet`) Layer 2 wire builder.
//!
//! Standard: MIT Roofnet (EtherType 0x0641).

use alloc::vec::Vec;

use crate::ast::RoofnetSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `roofnet` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x45, 0x00, 0x00, 0x18, 0x00, 0x01, 0x40, 0x00,
    0x40, 0x3B, 0x26, 0xA6, 0x0A, 0x01, 0x00, 0x01, 0x0A, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `roofnet` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_roofnet_frame(
    ctx: &WireContext<'_>,
    spec: &RoofnetSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.version {
        body[0] = v;
    }
    if let Some(v) = spec.rtype {
        body[1] = v;
    }
    if let Some(v) = spec.nlinks {
        body[2] = v;
    }
    if let Some(v) = spec.nextent {
        body[3] = v;
    }
    if let Some(v) = spec.rlen {
        body[10..12].copy_from_slice(&v.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x0641,
        &body,
    ))
}
