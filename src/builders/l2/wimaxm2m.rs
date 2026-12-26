//! WiMAX MAC-to-MAC (M2M) Ethernet (0x08F0) (`wimaxm2m`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.16 WiMAX M2M (EtherType 0x08F0).

use alloc::vec::Vec;

use crate::ast::Wimaxm2mSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `wimaxm2m` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `wimaxm2m` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_wimaxm2m_frame(
    ctx: &WireContext<'_>,
    spec: &Wimaxm2mSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let base = spec.m2mdata.as_deref().unwrap_or(DEFAULT_BODY);
    let mut body = Vec::with_capacity(base.len() + payload_bytes.len());
    body.extend_from_slice(base);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x08F0,
        &body,
    ))
}
