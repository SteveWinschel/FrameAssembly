//! Xerox Network Systems IDP (XNS) (`xnsidp`) Layer 2 wire builder.
//!
//! Standard: Xerox System Integration Standard XSIS 028112.

use crate::ast::XnsidpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `xnsidp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_xnsidp_frame(
    ctx: &WireContext<'_>,
    spec: &XnsidpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let checksum = spec.checksum.unwrap_or(0xFFFF);
    let length = spec.length.unwrap_or((30 + payload_bytes.len()) as u16);
    let hops = spec.hops.unwrap_or(0) & 0x0F;
    let mut pkttype = spec.pkttype.unwrap_or(1);
    if spec.rip == Some(true) {
        pkttype = 1;
    }
    if spec.echo == Some(true) {
        pkttype = 2;
    }
    if spec.pep == Some(true) {
        pkttype = 4;
    }
    if spec.spp == Some(true) {
        pkttype = 5;
    }
    let dstnet = spec.dstnet.unwrap_or(1);
    let dsthost = spec.dsthost.unwrap_or([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let dstsock = spec.dstsock.unwrap_or(1);
    let srcnet = spec.srcnet.unwrap_or(1);
    let srchost = spec.srchost.unwrap_or([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);
    let srcsock = spec.srcsock.unwrap_or(0x4000);
    let mut body = Vec::with_capacity(30 + payload_bytes.len());
    body.extend_from_slice(&checksum.to_be_bytes());
    body.extend_from_slice(&length.to_be_bytes());
    body.push(hops);
    body.push(pkttype);
    body.extend_from_slice(&dstnet.to_be_bytes());
    body.extend_from_slice(&dsthost);
    body.extend_from_slice(&dstsock.to_be_bytes());
    body.extend_from_slice(&srcnet.to_be_bytes());
    body.extend_from_slice(&srchost);
    body.extend_from_slice(&srcsock.to_be_bytes());
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x0600,
        &body,
    ))
}
