//! Digium TDMoE Protocol (0xD00D) (`tdmoe`) Layer 2 wire builder.
//!
//! Standard: Digium/Asterisk DAHDI TDMoE (EtherType 0xD00D).

use alloc::vec::Vec;

use crate::ast::TdmoeSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `tdmoe` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `tdmoe` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_tdmoe_frame(
    ctx: &WireContext<'_>,
    spec: &TdmoeSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.subaddr {
        body[0..2].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.samples {
        body[2] = v;
    }
    if let Some(v) = spec.flags {
        body[3] = v;
    }
    if let Some(v) = spec.channels {
        body[4] = v;
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0xD00D,
        &body,
    ))
}
