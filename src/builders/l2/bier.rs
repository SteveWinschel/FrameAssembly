//! Bit Index Explicit Replication (BIER, RFC 8296) (`bier`) Layer 2 wire builder.
//!
//! Standard: RFC 8296 (EtherType 0xAB37 non-MPLS / MPLS BIFT).

use alloc::vec::Vec;

use crate::ast::BierSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `bier` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x10, 0x00, 0x50, 0x01, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x45, 0x00, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x66, 0xCE,
    0x0A, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x02, 0x04, 0xD2, 0x16, 0x2E, 0x00, 0x08, 0x00, 0x00,
];

/// Builds a `bier` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_bier_frame(
    ctx: &WireContext<'_>,
    spec: &BierSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    let mut bift_word = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    if let Some(v) = spec.biftid {
        bift_word = (bift_word & 0x0000_0FFF) | ((v & 0x000F_FFFF) << 12);
    }
    if let Some(v) = spec.tcval {
        bift_word = (bift_word & 0xFFFF_F1FF) | (u32::from(v & 0x07) << 9);
    }
    if let Some(v) = spec.sbit {
        bift_word = (bift_word & 0xFFFF_FEFF) | (u32::from(u8::from(v)) << 8);
    }
    if let Some(v) = spec.bierttl {
        bift_word = (bift_word & 0xFFFF_FF00) | u32::from(v);
    }
    body[0..4].copy_from_slice(&bift_word.to_be_bytes());

    let mut hdr_word = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    if let Some(v) = spec.nibble {
        hdr_word = (hdr_word & 0x0FFF_FFFF) | (u32::from(v & 0x0F) << 28);
    }
    if let Some(v) = spec.ver {
        hdr_word = (hdr_word & 0xF0FF_FFFF) | (u32::from(v & 0x0F) << 24);
    }
    if let Some(v) = spec.bsl {
        hdr_word = (hdr_word & 0xFF0F_FFFF) | (u32::from(v & 0x0F) << 20);
    }
    if let Some(v) = spec.entropy {
        hdr_word = (hdr_word & 0xFFF0_0000) | (v & 0x000F_FFFF);
    }
    body[4..8].copy_from_slice(&hdr_word.to_be_bytes());

    if let Some(v) = spec.oam {
        body[8] = ((v & 0x03) << 6) | (body[8] & 0x3F);
    }
    if let Some(v) = spec.proto {
        body[9] = v;
    }
    if let Some(v) = spec.bfirid {
        body[10..12].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(bs) = &spec.bitstring {
        let len = bs.len().min(8);
        body[12..12 + len].copy_from_slice(&bs[..len]);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0xAB37,
        &body,
    ))
}
