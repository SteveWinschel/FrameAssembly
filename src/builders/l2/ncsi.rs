//! DMTF NC-SI (Network Controller Sideband Interface) (`ncsi`) Layer 2 wire builder.
//!
//! Standard: DMTF DSP0222 v1.2.0.

use crate::ast::NcsiSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `ncsi` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_ncsi_frame(
    ctx: &WireContext<'_>,
    spec: &NcsiSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mcid = spec.mcid.unwrap_or(0);
    let hdrrev = spec.hdrrev.unwrap_or(1);
    let inst = spec.instanceid.unwrap_or(1);
    let mut cmdtype = spec.cmdtype.unwrap_or(0);
    if spec.clearstate == Some(true) {
        cmdtype = 0x00;
    }
    if spec.getver == Some(true) {
        cmdtype = 0x15;
    }
    if spec.getcap == Some(true) {
        cmdtype = 0x16;
    }
    if spec.response == Some(true) {
        cmdtype |= 0x80;
    }
    let pkgid = spec.pkgid.unwrap_or(0) & 0x07;
    let chid = spec.channelid.unwrap_or(0) & 0x1F;
    let paylen = spec.paylen.unwrap_or(0) & 0x0FFF;
    let respcode = spec.respcode.unwrap_or(0);
    let reasoncode = spec.reasoncode.unwrap_or(0);
    let checksum = spec.checksum.unwrap_or(0);
    let is_resp = (cmdtype & 0x80) != 0 || respcode != 0 || reasoncode != 0;
    let mut body = Vec::with_capacity(24 + payload_bytes.len());
    body.push(mcid);
    body.push(hdrrev);
    body.push(0);
    body.push(inst);
    body.push(cmdtype);
    body.push((pkgid << 5) | chid);
    body.extend_from_slice(&paylen.to_be_bytes());
    body.extend_from_slice(&[0u8; 8]);
    if is_resp {
        body.extend_from_slice(&respcode.to_be_bytes());
        body.extend_from_slice(&reasoncode.to_be_bytes());
    }
    body.extend_from_slice(&checksum.to_be_bytes());
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88F8,
        &body,
    ))
}
