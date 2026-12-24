//! MPLS Pseudowire OAM (RFC 6478) (`pwoam`) Layer 2 wire builder.
//!
//! Standard: RFC 6478 (GAL Label 13 + G-ACh 0x0027).

use alloc::vec::Vec;

use crate::ast::PwoamSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `pwoam` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0xD1, 0x01, 0x10, 0x00, 0x00, 0x27, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `pwoam` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_pwoam_frame(
    ctx: &WireContext<'_>,
    spec: &PwoamSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(refreshtimer) = spec.refreshtimer {
        body[8..10].copy_from_slice(&refreshtimer.to_be_bytes());
    }
    if let Some(totaltlvlen) = spec.totaltlvlen {
        body[10..12].copy_from_slice(&totaltlvlen.to_be_bytes());
    }
    if let Some(oamflags) = spec.oamflags {
        body[12] = oamflags;
    }
    if let Some(tlvtype) = spec.tlvtype {
        body[13..15].copy_from_slice(&tlvtype.to_be_bytes());
    }
    if let Some(code) = spec.code {
        body[15..19].copy_from_slice(&code.to_be_bytes());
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
