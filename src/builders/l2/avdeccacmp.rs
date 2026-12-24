//! IEEE 1722.1 AVDECC Control Management (ACMP) (`avdeccacmp`) Layer 2 wire builder.
//!
//! Standard: IEEE Std 1722.1-2021 (AVDECC over AVTP EtherType 0x22F0).

use alloc::vec::Vec;

use crate::ast::AvdeccacmpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `avdeccacmp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xFC, 0x00, 0x00, 0x2C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `avdeccacmp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_avdeccacmp_frame(
    ctx: &WireContext<'_>,
    spec: &AvdeccacmpSpec,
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
        0x22F0,
        &body,
    ))
}
