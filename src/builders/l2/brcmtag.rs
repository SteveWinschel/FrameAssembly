//! Broadcom Switch Tag Protocol (BRCM-Tag) (`brcmtag`) Layer 2 wire builder.
//!
//! Standard: Linux net/dsa/tag_brcm.c / Broadcom StrataXGS/Robo.

use crate::ast::BrcmtagSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `brcmtag` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_brcmtag_frame(
    ctx: &WireContext<'_>,
    spec: &BrcmtagSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let opcode = spec.opcode.unwrap_or(0) & 0x07;
    let tcval = spec.tcval.unwrap_or(0) & 0x07;
    let te = spec.te.unwrap_or(0) & 0x03;
    let ts = u8::from(spec.ts.unwrap_or(false));
    let dstportmap = spec.dstportmap.unwrap_or(0);
    let srcportid = spec.srcportid.unwrap_or(0) & 0x1F;
    let reason = spec.reason.unwrap_or(0);
    let mirror = u8::from(spec.mirror.unwrap_or(false));
    let padbyte = spec.padbyte.unwrap_or(0xAA);
    let paylen = spec.paylen.unwrap_or(42);
    let mut body = Vec::with_capacity(4 + usize::from(paylen) + payload_bytes.len());
    body.push((opcode << 5) | (tcval << 2) | te);
    if mirror != 0 || reason != 0 {
        body.push((ts << 7) | (mirror << 6) | srcportid);
        body.push(reason);
        body.push((dstportmap & 0xFF) as u8);
    } else {
        body.push((ts << 7) | ((dstportmap >> 8) as u8 & 0x7F));
        body.push((dstportmap & 0xFF) as u8);
        body.push(srcportid);
    }
    body.resize(4 + usize::from(paylen), padbyte);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x8874,
        &body,
    ))
}
