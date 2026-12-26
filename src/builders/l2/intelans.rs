//! Intel ANS NIC Teaming Probe (`intelans`) Layer 2 wire builder.
//!
//! Standard: Intel Advanced Networking Services Probe (EtherType 0x886D).

use alloc::vec::Vec;

use crate::ast::IntelansSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `intelans` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `intelans` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_intelans_frame(
    ctx: &WireContext<'_>,
    spec: &IntelansSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.appid {
        body[0..2].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.revid {
        body[2..4].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.seqnum {
        body[4..8].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.senderid {
        body[8..12].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.teamid {
        body[12..16].copy_from_slice(&v.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x886D,
        &body,
    ))
}
