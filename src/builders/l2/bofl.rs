//! Wellfleet / Nortel Breath of Life (0x8102) (`bofl`) Layer 2 wire builder.
//!
//! Standard: Wellfleet/Bay/Nortel BOFL (EtherType 0x8102).

use alloc::vec::Vec;

use crate::ast::BoflSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `bofl` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `bofl` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_bofl_frame(
    ctx: &WireContext<'_>,
    spec: &BoflSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let pdu = spec.pdu.unwrap_or(0x0101_0000);
    let seqnum = spec.seqnum.unwrap_or(1);
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(&pdu.to_be_bytes());
    body.extend_from_slice(&seqnum.to_be_bytes());
    body.resize(DEFAULT_BODY.len(), 0);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8102,
        &body,
    ))
}
