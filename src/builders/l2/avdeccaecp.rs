//! IEEE 1722.1 AVDECC Control (AECP) (`avdeccaecp`) Layer 2 wire builder.
//!
//! Standard: IEEE 1722.1-2013 §9.

use alloc::vec;
use alloc::vec::Vec;

use crate::ast::AvdeccaecpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Builds a `avdeccaecp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_avdeccaecp_frame(
    ctx: &WireContext<'_>,
    spec: &AvdeccaecpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let msgtype = spec.msgtype.unwrap_or(0) & 0x0F;
    let status = spec.status.unwrap_or(0) & 0x1F;
    let targetid = spec.targetid.unwrap_or(1);
    let ctrlid = spec.ctrlid.unwrap_or(2);
    let seqid = spec.seqid.unwrap_or(1);
    let cmdtype = spec.cmdtype.unwrap_or(0);
    let st_len = (u16::from(status) << 11) | 16u16;
    let mut body = vec![0u8; 46];
    body[0] = 0xFB;
    body[1] = msgtype;
    body[2..4].copy_from_slice(&st_len.to_be_bytes());
    body[4..12].copy_from_slice(&targetid.to_be_bytes());
    body[12..20].copy_from_slice(&ctrlid.to_be_bytes());
    body[20..22].copy_from_slice(&seqid.to_be_bytes());
    body[22..24].copy_from_slice(&cmdtype.to_be_bytes());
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
