//! RoCEv1 / InfiniBand over Ethernet (0x8915) (`roce`) Layer 2 wire builder.
//!
//! Standard: IBTA Annex A16 RoCEv1 (EtherType 0x8915).

use alloc::vec::Vec;

use crate::ast::RoceSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `roce` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x60, 0x00, 0x00, 0x0A, 0x1B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `roce` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_roce_frame(
    ctx: &WireContext<'_>,
    spec: &RoceSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8915,
        &body,
    ))
}
