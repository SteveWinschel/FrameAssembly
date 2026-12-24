//! AppleTalk Address Resolution Protocol (AARP) (`aarp`) Layer 2 wire builder.
//!
//! Standard: Inside AppleTalk (2nd Ed.) Ch. 3.

use crate::ast::AarpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `aarp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_aarp_frame(
    ctx: &WireContext<'_>,
    spec: &AarpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let hwtype = spec.hwtype.unwrap_or(1);
    let prototype = spec.prototype.unwrap_or(0x809B);
    let hwlen = spec.hwlen.unwrap_or(6);
    let protolen = spec.protolen.unwrap_or(4);
    let mut opcode = spec.opcode.unwrap_or(1);
    if spec.request == Some(true) {
        opcode = 1;
    }
    if spec.response == Some(true) {
        opcode = 2;
    }
    if spec.probe == Some(true) {
        opcode = 3;
    }
    let srchw = spec.srchw.unwrap_or([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);
    let srcnet = spec.srcnet.unwrap_or(1);
    let srcnode = spec.srcnode.unwrap_or(1);
    let dsthw = spec.dsthw.unwrap_or([0; 6]);
    let dstnet = spec.dstnet.unwrap_or(1);
    let dstnode = spec.dstnode.unwrap_or(2);
    let mut body = Vec::with_capacity(28 + payload_bytes.len());
    body.extend_from_slice(&hwtype.to_be_bytes());
    body.extend_from_slice(&prototype.to_be_bytes());
    body.push(hwlen);
    body.push(protolen);
    body.extend_from_slice(&opcode.to_be_bytes());
    body.extend_from_slice(&srchw);
    body.push(0);
    body.extend_from_slice(&srcnet.to_be_bytes());
    body.push(srcnode);
    body.extend_from_slice(&dsthw);
    body.push(0);
    body.extend_from_slice(&dstnet.to_be_bytes());
    body.push(dstnode);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x80F3,
        &body,
    ))
}
