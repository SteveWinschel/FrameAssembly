//! IEEE 802.1Qbg Edge Control Protocol (ECP) (`ecp`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.1Qbg-2012.

use crate::ast::EcpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `ecp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_ecp_frame(
    ctx: &WireContext<'_>,
    spec: &EcpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.version.unwrap_or(1) & 0x0F;
    let mut op = spec.op.unwrap_or(0) & 0x0F;
    if spec.req == Some(true) {
        op = 0;
    }
    if spec.ackflag == Some(true) {
        op = 1;
    }
    let mut subtype = spec.subtype.unwrap_or(1);
    if spec.vdp == Some(true) {
        subtype = 1;
    }
    if spec.schan == Some(true) {
        subtype = 2;
    }
    let seqnum = spec.seqnum.unwrap_or(1);
    let tlvtype = spec.tlvtype.unwrap_or(0) & 0x7F;
    let tlvlen = spec.tlvlen.unwrap_or(0) & 0x01FF;
    let mut body = Vec::with_capacity(46 + payload_bytes.len());
    body.push((ver << 4) | op);
    body.push(0);
    body.extend_from_slice(&subtype.to_be_bytes());
    body.extend_from_slice(&seqnum.to_be_bytes());
    if tlvtype != 0 || tlvlen != 0 {
        let th = (u16::from(tlvtype) << 9) | tlvlen;
        body.extend_from_slice(&th.to_be_bytes());
    }
    body.resize(46, 0);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x8940,
        &body,
    ))
}
