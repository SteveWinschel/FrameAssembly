//! IEEE 1722.1 AVDECC Control Management (ACMP) (`avdeccacmp`) Layer 2 wire builder.
//!
//! Standard: IEEE Std 1722.1-2021 (AVDECC over AVTP EtherType 0x22F0).

use alloc::vec::Vec;

use crate::ast::AvdeccacmpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `avdeccacmp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xFC, 0x00, 0x00, 0x2C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `avdeccacmp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_avdeccacmp_frame(
    ctx: &WireContext<'_>,
    spec: &AvdeccacmpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.subtype {
        body[0] = v;
    }
    if let Some(v) = spec.msgtype {
        body[1] = (body[1] & 0xF0) | (v & 0x0F);
    }
    if let Some(v) = spec.validtime {
        body[2] = ((v & 0x1F) << 3) | (body[2] & 0x07);
    }
    if let Some(v) = spec.entityid {
        body[4..12].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.modelid {
        body[12..20].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.entitycaps {
        body[20..24].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.talkersources {
        body[24..26].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.talkercaps {
        body[26..28].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.listenersinks {
        body[28..30].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.listenercaps {
        body[30..32].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.controllercaps {
        body[32..36].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.availableidx {
        body[36..40].copy_from_slice(&v.to_be_bytes());
    }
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
