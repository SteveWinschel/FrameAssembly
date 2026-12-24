//! Banyan VINES IP (`vinesip`) Layer 2 wire builder.
//!
//! Standard: Banyan VINES Protocol Definition (000605-000).

use crate::ast::VinesipSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `vinesip` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_vinesip_frame(
    ctx: &WireContext<'_>,
    spec: &VinesipSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let checksum = spec.checksum.unwrap_or(0xFFFF);
    let length = spec.length.unwrap_or((18 + payload_bytes.len()) as u16);
    let mut tctrl = spec.tctrl.unwrap_or(0);
    if let Some(h) = spec.hops {
        tctrl = (tctrl & 0xF0) | (h & 0x0F);
    }
    let mut protocol = spec.protocol.unwrap_or(1);
    if spec.ipc == Some(true) {
        protocol = 1;
    }
    if spec.spp == Some(true) {
        protocol = 2;
    }
    if spec.arp == Some(true) {
        protocol = 4;
    }
    if spec.rtp == Some(true) {
        protocol = 5;
    }
    let dstnet = spec.dstnet.unwrap_or(1);
    let dstsub = spec.dstsub.unwrap_or(1);
    let srcnet = spec.srcnet.unwrap_or(1);
    let srcsub = spec.srcsub.unwrap_or(2);
    let mut body = Vec::with_capacity(18 + payload_bytes.len());
    body.extend_from_slice(&checksum.to_be_bytes());
    body.extend_from_slice(&length.to_be_bytes());
    body.push(tctrl);
    body.push(protocol);
    body.extend_from_slice(&dstnet.to_be_bytes());
    body.extend_from_slice(&dstsub.to_be_bytes());
    body.extend_from_slice(&srcnet.to_be_bytes());
    body.extend_from_slice(&srcsub.to_be_bytes());
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x0BAD,
        &body,
    ))
}
