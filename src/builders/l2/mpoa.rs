//! ATM MPOA over Ethernet (0x884C) (`mpoa`) Layer 2 wire builder.
//!
//! Standard: ATM Forum AF-MPOA-0087 (EtherType 0x884C).

use alloc::vec::Vec;

use crate::ast::MpoaSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `mpoa` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `mpoa` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_mpoa_frame(
    ctx: &WireContext<'_>,
    spec: &MpoaSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.tag {
        body[0..2].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(data) = &spec.mpoadata {
        let len = data.len().min(44);
        body[2..2 + len].copy_from_slice(&data[..len]);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x884C,
        &body,
    ))
}
