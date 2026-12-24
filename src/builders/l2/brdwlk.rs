//! Cisco Boardwalk Fibre Channel Encapsulation (`brdwlk`) Layer 2 wire builder.
//!
//! Standard: Cisco Boardwalk Header Format (0x88AE).

use crate::ast::BrdwlkSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Default zero-modifier `brdwlk` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02,
    0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `brdwlk` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_brdwlk_frame(
    ctx: &WireContext<'_>,
    spec: &BrdwlkSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.version.unwrap_or(1);
    let flags = spec.flags.unwrap_or(0);
    let vsan = spec.vsan.unwrap_or(1) & 0x0FFF;
    let sof = spec.sof.unwrap_or(0x2E);
    let eof = spec.eof.unwrap_or(0x41);
    let rctl = spec.rctl.unwrap_or(0x22);
    let did = spec.did.unwrap_or(1) & 0x00FF_FFFF;
    let sid = spec.sid.unwrap_or(2) & 0x00FF_FFFF;
    let fctype = spec.fctype.unwrap_or(8);
    let oxid = spec.oxid.unwrap_or(1);
    let rxid = spec.rxid.unwrap_or(0xFFFF);
    let mut body = Vec::with_capacity(48 + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    body[0] = ver;
    body[1] = flags;
    if vsan != 1 {
        body[2..4].copy_from_slice(&vsan.to_be_bytes());
    }
    if sof != 0x2E {
        body[4] = sof;
    }
    if eof != 0x41 {
        body[5] = eof;
    }
    body[8] = rctl;
    body[9] = (did >> 16) as u8;
    body[10] = (did >> 8) as u8;
    body[11] = did as u8;
    body[13] = (sid >> 16) as u8;
    body[14] = (sid >> 8) as u8;
    body[15] = sid as u8;
    body[16] = fctype;
    body[24..26].copy_from_slice(&oxid.to_be_bytes());
    if rxid != 0xFFFF {
        body[26..28].copy_from_slice(&rxid.to_be_bytes());
    }
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88AE,
        &body,
    ))
}
