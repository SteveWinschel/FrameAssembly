//! Novell IPX over IEEE 802.2 LLC (SAP 0xE0) (`ipxllc`) Layer 2 wire builder.
//!
//! Standard: Novell IPX 802.2 LLC (DSAP/SSAP 0xE0).

use alloc::vec::Vec;

use crate::ast::IpxllcSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `ipxllc` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xE0, 0xE0, 0x03, 0xFF, 0xFF, 0x00, 0x1E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `ipxllc` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_ipxllc_frame(
    ctx: &WireContext<'_>,
    spec: &IpxllcSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(checksum) = spec.checksum {
        body[3..5].copy_from_slice(&checksum.to_be_bytes());
    }
    if let Some(ipxlen) = spec.ipxlen {
        body[5..7].copy_from_slice(&ipxlen.to_be_bytes());
    }
    if let Some(hops) = spec.hops {
        body[7] = hops;
    }
    if let Some(pkttype) = spec.pkttype {
        body[8] = pkttype;
    }
    if let Some(dstnet) = spec.dstnet {
        body[9..13].copy_from_slice(&dstnet.to_be_bytes());
    }
    if let Some(dstsock) = spec.dstsock {
        body[19..21].copy_from_slice(&dstsock.to_be_bytes());
    }
    if let Some(srcnet) = spec.srcnet {
        body[21..25].copy_from_slice(&srcnet.to_be_bytes());
    }
    if let Some(srcsock) = spec.srcsock {
        body[31..33].copy_from_slice(&srcsock.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x0021,
        &body,
    ))
}
