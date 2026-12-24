//! ATA over Ethernet (AoE) (`aoe`) Layer 2 wire builder.
//!
//! Standard: Coraid AoE Specification Rev 11.

use crate::ast::AoeSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `aoe` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_aoe_frame(
    ctx: &WireContext<'_>,
    spec: &AoeSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.version.unwrap_or(1) & 0x0F;
    let resp = spec.response.unwrap_or(false);
    let errf = spec.errorflag.unwrap_or(false);
    let errcode = spec.errcode.unwrap_or(0);
    let major = spec.major.unwrap_or(1);
    let minor = spec.minor.unwrap_or(2);
    let cmd = spec.cmd.unwrap_or(1);
    let tag = spec.tag.unwrap_or(1);
    let bufcnt = spec.bufcnt.unwrap_or(16);
    let firmware = spec.firmware.unwrap_or(256);
    let scnt = spec.scnt.unwrap_or(16);
    let aoever = spec.aoever.unwrap_or(1) & 0x0F;
    let ccmd = spec.ccmd.unwrap_or(0) & 0x0F;
    let aflags = spec.aflags.unwrap_or(0);
    let lba = spec.lba.unwrap_or(0);
    let mut body = Vec::with_capacity(22 + payload_bytes.len());
    body.push((ver << 4) | (u8::from(resp) << 3) | (u8::from(errf) << 2));
    body.push(errcode);
    body.extend_from_slice(&major.to_be_bytes());
    body.push(minor);
    body.push(cmd);
    body.extend_from_slice(&tag.to_be_bytes());
    if cmd == 0 {
        body.push(aflags);
        body.push(0);
        body.push(scnt);
        body.push(0);
        body.extend_from_slice(&lba.to_le_bytes()[..6]);
        body.extend_from_slice(&[0, 0]);
    } else {
        body.extend_from_slice(&bufcnt.to_be_bytes());
        body.extend_from_slice(&firmware.to_be_bytes());
        body.push(scnt);
        body.push((aoever << 4) | ccmd);
        body.extend_from_slice(&[0, 0]);
    }
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88A2,
        &body,
    ))
}
