//! IEEE 1722.1 AVDECC Discovery (ADP) (`avdeccadp`) Layer 2 wire builder.
//!
//! Standard: IEEE 1722.1-2013 §6.

use alloc::vec;
use alloc::vec::Vec;

use crate::ast::AvdeccadpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default AVDECC Entity ID matching the default wire body.
const DEF_ENTITY_ID: u64 = 0x0011_22FF_FE33_4455;

/// Builds a `avdeccadp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_avdeccadp_frame(
    ctx: &WireContext<'_>,
    spec: &AvdeccadpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let msgtype = spec.msgtype.unwrap_or(2) & 0x0F;
    let validtime = spec.validtime.unwrap_or(10) & 0x1F;
    let entityid = spec.entityid.unwrap_or(DEF_ENTITY_ID);
    let modelid = spec.modelid.unwrap_or(0);
    let entitycaps = spec.entitycaps.unwrap_or(0);
    let vt_len = (u16::from(validtime) << 11) | 56u16;
    let mut body = vec![0u8; 68];
    body[0] = 0xFA;
    body[1] = msgtype;
    body[2..4].copy_from_slice(&vt_len.to_be_bytes());
    body[4..12].copy_from_slice(&entityid.to_be_bytes());
    body[12..20].copy_from_slice(&modelid.to_be_bytes());
    body[20..24].copy_from_slice(&entitycaps.to_be_bytes());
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
