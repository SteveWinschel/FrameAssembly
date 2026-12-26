//! RoCEv1 / InfiniBand over Ethernet (0x8915) (`roce`) Layer 2 wire builder.
//!
//! Standard: IBTA Annex A16 RoCEv1 (EtherType 0x8915).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::RoceSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `roce` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x60, 0x00, 0x00, 0x0A, 0x1B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `roce` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_roce_frame(
    ctx: &WireContext<'_>,
    spec: &RoceSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    let mut word0 = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    if let Some(v) = spec.grhver {
        word0 = (word0 & 0x0FFF_FFFF) | (u32::from(v & 0x0F) << 28);
    }
    if let Some(v) = spec.tclass {
        word0 = (word0 & 0xF00F_FFFF) | (u32::from(v) << 20);
    }
    if let Some(v) = spec.flabel {
        word0 = (word0 & 0xFFF0_0000) | (v & 0x000F_FFFF);
    }
    body[0..4].copy_from_slice(&word0.to_be_bytes());
    if let Some(v) = spec.paylen {
        body[4..6].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.nxthdr {
        body[6] = v;
    }
    if let Some(v) = spec.hlim {
        body[7] = v;
    }
    if let Some(IpAddr::V6(v6)) = spec.sgid {
        body[8..24].copy_from_slice(&v6.octets());
    }
    if let Some(IpAddr::V6(v6)) = spec.dgid {
        body[24..40].copy_from_slice(&v6.octets());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8915,
        &body,
    ))
}
