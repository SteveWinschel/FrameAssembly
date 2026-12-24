//! IBM Remote Program Load (RPL) (`ibmrpl`) Layer 2 wire builder.
//!
//! Standard: IBM RPL Specification (LLC DSAP/SSAP 0xFC).

use crate::ast::IbmrplSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `ibmrpl` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_ibmrpl_frame(
    ctx: &WireContext<'_>,
    spec: &IbmrplSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut cmd = spec.cmd.unwrap_or(1);
    if spec.find == Some(true) {
        cmd = 1;
    }
    if spec.found == Some(true) {
        cmd = 2;
    }
    if spec.sendfile == Some(true) {
        cmd = 4;
    }
    if spec.filedata == Some(true) {
        cmd = 8;
    }
    let corr = spec.correlator.unwrap_or(0);
    let respcorr = spec.respcorrelator.unwrap_or(0);
    let maxframe = spec.maxframe.unwrap_or(1492);
    let connclass = spec.connclass.unwrap_or(0);
    let mut rpl = Vec::with_capacity(24);
    rpl.extend_from_slice(&0u16.to_be_bytes());
    rpl.extend_from_slice(&cmd.to_be_bytes());
    rpl.extend_from_slice(&corr.to_be_bytes());
    if respcorr != 0 || maxframe != 1492 || connclass != 0 {
        rpl.extend_from_slice(&respcorr.to_be_bytes());
        rpl.extend_from_slice(&maxframe.to_be_bytes());
        rpl.extend_from_slice(&connclass.to_be_bytes());
    }
    let length = spec.length.unwrap_or(rpl.len() as u16);
    rpl[0..2].copy_from_slice(&length.to_be_bytes());
    let mut body = Vec::with_capacity(3 + rpl.len() + payload_bytes.len());
    body.extend_from_slice(&[0xFC, 0xFC, 0x03]);
    body.extend_from_slice(&rpl);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        body.len() as u16,
        &body,
    ))
}
