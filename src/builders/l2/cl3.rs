//! CableLabs Layer-3 Protocol (CL3, 0xB4E3) (`cl3`) Layer 2 wire builder.
//!
//! Standard: CableLabs Dual-Channel Wi-Fi CL3 (EtherType 0xB4E3).

use alloc::vec::Vec;

use crate::ast::Cl3Spec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `cl3` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x08, 0x00, 0x45, 0x00, 0x00, 0x14, 0x00, 0x01, 0x40, 0x00, 0x40, 0x3B, 0x26, 0xAA,
    0x0A, 0x01, 0x00, 0x01, 0x0A, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `cl3` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_cl3_frame(
    ctx: &WireContext<'_>,
    spec: &Cl3Spec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    if let Some(data) = &spec.cl3data {
        body.extend_from_slice(&DEFAULT_BODY[..2]);
        body.extend_from_slice(data);
        while body.len() < 46 {
            body.push(0);
        }
    } else {
        body.extend_from_slice(DEFAULT_BODY);
    }
    if let Some(v) = spec.version {
        body[0] = ((v & 0x0F) << 4) | (body[0] & 0x0F);
    }
    if let Some(v) = spec.cmd {
        body[1] = v;
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0xB4E3,
        &body,
    ))
}
