//! IBM SNA over Ethernet (0x80D5) (`snaeth`) Layer 2 wire builder.
//!
//! Standard: IBM SNA Ethernet Type 0x80D5.

use alloc::vec::Vec;

use crate::ast::SnaethSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `snaeth` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x03, 0x00, 0x04, 0x04, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `snaeth` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_snaeth_frame(
    ctx: &WireContext<'_>,
    spec: &SnaethSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let snalen = spec.snalen.unwrap_or(3);
    let padbyte = spec.padbyte.unwrap_or(0);
    let dsap = spec.dsap.unwrap_or(4);
    let ssap = spec.ssap.unwrap_or(4);
    let ctrl = spec.ctrl.unwrap_or(3);
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(&snalen.to_be_bytes());
    body.push(padbyte);
    body.push(dsap);
    body.push(ssap);
    body.push(ctrl);
    body.resize(DEFAULT_BODY.len(), 0);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x80D5,
        &body,
    ))
}
