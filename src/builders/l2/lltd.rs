//! Link Layer Topology Discovery (LLTD) (`lltd`) Layer 2 wire builder.
//!
//! Standard: Microsoft LLTD Protocol Specification (MS-LLTD).

use crate::ast::LltdSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `lltd` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_lltd_frame(
    ctx: &WireContext<'_>,
    spec: &LltdSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.version.unwrap_or(1);
    let tos = spec.tos.unwrap_or(0);
    let res = spec.reserved.unwrap_or(0);
    let mut func = spec.function.unwrap_or(0);
    if spec.discover == Some(true) {
        func = 0;
    }
    if spec.hello == Some(true) {
        func = 1;
    }
    if spec.query == Some(true) {
        func = 7;
    }
    if spec.reset == Some(true) {
        func = 9;
    }
    let realdst = spec.realdst.unwrap_or([0; 6]);
    let realsrc = spec.realsrc.unwrap_or([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);
    let seqnum = spec.seqnum.unwrap_or(1);
    let gennum = spec.gennum.unwrap_or(0);
    let numstations = spec.numstations.unwrap_or(0);
    let mut body = Vec::with_capacity(22 + payload_bytes.len());
    body.push(ver);
    body.push(tos);
    body.push(res);
    body.push(func);
    body.extend_from_slice(&realdst);
    body.extend_from_slice(&realsrc);
    body.extend_from_slice(&seqnum.to_be_bytes());
    body.extend_from_slice(&gennum.to_be_bytes());
    body.extend_from_slice(&numstations.to_be_bytes());
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x88D9,
        &body,
    ))
}
