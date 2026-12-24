//! MPLS Static PW MAC Withdraw (RFC 7392) (`mplsmac`) Layer 2 wire builder.
//!
//! Standard: RFC 7392 (GAL Label 13 + G-ACh 0x0028).

use alloc::vec::Vec;

use crate::ast::MplsmacSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `mplsmac` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0xD1, 0x01, 0x10, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `mplsmac` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_mplsmac_frame(
    ctx: &WireContext<'_>,
    spec: &MplsmacSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(reserved) = spec.reserved {
        body[8..10].copy_from_slice(&reserved.to_be_bytes());
    }
    if let Some(totaltlvlen) = spec.totaltlvlen {
        body[10..12].copy_from_slice(&totaltlvlen.to_be_bytes());
    }
    if let Some(mwflags) = spec.mwflags {
        body[12] = mwflags;
    }
    if let Some(tlvseq) = spec.tlvseq {
        body[13..17].copy_from_slice(&tlvseq.to_be_bytes());
    }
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
