//! Cisco MDS Switch Header (MDSHDR) (`mdshdr`) Layer 2 wire builder.
//!
//! Standard: Cisco MDS 9000 Internal Switch Header (0xFCFC).

use crate::ast::MdshdrSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Default zero-modifier `mdshdr` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x22, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `mdshdr` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_mdshdr_frame(
    ctx: &WireContext<'_>,
    spec: &MdshdrSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(56 + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.version {
        body[0] = (body[0] & 0x0F) | ((v & 0x0F) << 4);
    }
    if let Some(v) = spec.sofbits {
        body[1] = v;
    }
    if let Some(v) = spec.pktlen {
        body[2..4].copy_from_slice(&(v & 0x0FFF).to_be_bytes());
    }
    if let Some(v) = spec.dstidx {
        body[8..10].copy_from_slice(&(v & 0x03FF).to_be_bytes());
    }
    if let Some(v) = spec.srcidx {
        body[10..12].copy_from_slice(&(v & 0x03FF).to_be_bytes());
    }
    if let Some(v) = spec.vsan {
        body[12..14].copy_from_slice(&(v & 0x0FFF).to_be_bytes());
    }
    if let Some(v) = spec.rctl {
        body[16] = v;
    }
    if let Some(v) = spec.did {
        body[17] = (v >> 16) as u8;
        body[18] = (v >> 8) as u8;
        body[19] = v as u8;
    }
    if let Some(v) = spec.sid {
        body[21] = (v >> 16) as u8;
        body[22] = (v >> 8) as u8;
        body[23] = v as u8;
    }
    if let Some(v) = spec.fctype {
        body[24] = v;
    }
    if let Some(v) = spec.oxid {
        body[32..34].copy_from_slice(&v.to_be_bytes());
    }
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0xFCFC,
        &body,
    ))
}
