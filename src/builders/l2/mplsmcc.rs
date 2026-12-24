//! MPLS-TP Management Communication Channel (G-ACh 0x0001) (`mplsmcc`) Layer 2 wire builder.
//!
//! Standard: RFC 5586 / RFC 5718 (GAL Label 13 + G-ACh Channel Type 0x0001).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::MplsmccSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `mplsmcc` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0xD1, 0x01, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `mplsmcc` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_mplsmcc_frame(
    ctx: &WireContext<'_>,
    spec: &MplsmccSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == MplsmccSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        if !payload_bytes.is_empty() {
            body.extend_from_slice(payload_bytes);
        }
        return Ok(crate::packet::build_ethernet_and_l2(
            ctx.src_mac,
            ctx.dst_mac,
            ctx.l2,
            0x8847,
            &body,
        ));
    }
    let achver = spec.achver.unwrap_or(0);
    if achver > 15 {
        return Err(CompilerError::BackendError(String::from(
            "mplsmcc achver exceeds 4-bit limit",
        )));
    }
    let mccdata = spec.mccdata.as_deref().unwrap_or(&DEFAULT_BODY[8..]);
    let mut body = Vec::with_capacity(8 + mccdata.len() + payload_bytes.len());
    body.extend_from_slice(&[0x00, 0x00, 0xD1, 0x01, 0x10 | achver, 0x00, 0x00, 0x01]);
    body.extend_from_slice(mccdata);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8847,
        &body,
    ))
}
