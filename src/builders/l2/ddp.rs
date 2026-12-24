//! AppleTalk Datagram Delivery Protocol (DDP) (`ddp`) Layer 2 wire builder.
//!
//! Standard: Inside AppleTalk (2nd Ed.) Ch. 4.

use crate::ast::DdpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `ddp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_ddp_frame(
    ctx: &WireContext<'_>,
    spec: &DdpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let hops = u16::from(spec.hops.unwrap_or(0) & 0x0F);
    let length = spec.length.unwrap_or(16) & 0x03FF;
    let checksum = spec.checksum.unwrap_or(0);
    let dstnet = spec.dstnet.unwrap_or(1);
    let srcnet = spec.srcnet.unwrap_or(1);
    let dstnode = spec.dstnode.unwrap_or(2);
    let srcnode = spec.srcnode.unwrap_or(1);
    let dstsock = spec.dstsock.unwrap_or(128);
    let srcsock = spec.srcsock.unwrap_or(128);
    let mut ddptype = spec.ddptype.unwrap_or(11);
    if spec.rtmp == Some(true) {
        ddptype = 1;
    }
    if spec.nbp == Some(true) {
        ddptype = 2;
    }
    if spec.atp == Some(true) {
        ddptype = 3;
    }
    if spec.zip == Some(true) {
        ddptype = 6;
    }
    let mut body = Vec::with_capacity(24 + payload_bytes.len());
    body.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x08, 0x00, 0x07, 0x80, 0x9B]);
    body.extend_from_slice(&((hops << 10) | length).to_be_bytes());
    body.extend_from_slice(&checksum.to_be_bytes());
    body.extend_from_slice(&dstnet.to_be_bytes());
    body.extend_from_slice(&srcnet.to_be_bytes());
    body.push(dstnode);
    body.push(srcnode);
    body.push(dstsock);
    body.push(srcsock);
    body.push(ddptype);
    body.extend_from_slice(&[0, 0, 0]);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        body.len() as u16,
        &body,
    ))
}
