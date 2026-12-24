//! IEEE 802.15.4 over Ethernet (0x809A) (`wpaneth`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.15.4-2020 (Wireshark EtherType 0x809A).

use alloc::vec::Vec;

use crate::ast::WpanethSpec;
use crate::builders::WireContext;
use crate::builders::carriers::crc16_ieee802154;
use crate::error::CompilerError;

/// Default zero-modifier `wpaneth` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x41, 0x88, 0x01, 0x34, 0x12, 0xFF, 0xFF, 0x01, 0x00, 0xAA, 0xBB, 0x8E, 0x2A, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `wpaneth` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_wpaneth_frame(
    ctx: &WireContext<'_>,
    spec: &WpanethSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let fcf = spec.fcf.unwrap_or(0x8841);
    let macseq = spec.macseq.unwrap_or(1);
    let panid = spec.panid.unwrap_or(0x1234);
    let dstshort = spec.dstshort.unwrap_or(0xFFFF);
    let srcshort = spec.srcshort.unwrap_or(1);
    let macdata = spec.macdata.as_deref().unwrap_or(&[0xAA, 0xBB]);
    let mut body =
        Vec::with_capacity(DEFAULT_BODY.len().max(11 + macdata.len()) + payload_bytes.len());
    body.extend_from_slice(&fcf.to_le_bytes());
    body.push(macseq);
    body.extend_from_slice(&panid.to_le_bytes());
    body.extend_from_slice(&dstshort.to_le_bytes());
    body.extend_from_slice(&srcshort.to_le_bytes());
    body.extend_from_slice(macdata);
    let fcs = crc16_ieee802154(&body);
    body.extend_from_slice(&fcs.to_le_bytes());
    if spec.macdata.is_none() && body.len() < DEFAULT_BODY.len() {
        body.resize(DEFAULT_BODY.len(), 0);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x809A,
        &body,
    ))
}
