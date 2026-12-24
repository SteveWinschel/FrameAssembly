//! IEEE 802.21 Media Independent Handover (MIH) (`mih`) Layer 2 wire builder.
//!
//! Standard: IEEE Std 802.21-2008.

use crate::ast::MihSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `mih` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_mih_frame(
    ctx: &WireContext<'_>,
    spec: &MihSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.version.unwrap_or(1) & 0x0F;
    let ackreq = u8::from(spec.ackreq.unwrap_or(false));
    let ackrsp = u8::from(spec.ackrsp.unwrap_or(false));
    let uir = u8::from(spec.uir.unwrap_or(false));
    let mflag = u8::from(spec.mflag.unwrap_or(false));
    let fn_num = spec.r#fn.unwrap_or(0) & 0x7F;
    let sid = u16::from(spec.sid.unwrap_or(1) & 0x0F);
    let opcode = u16::from(spec.opcode.unwrap_or(1) & 0x03);
    let aid = spec.aid.unwrap_or(1) & 0x03FF;
    let tid = spec.tid.unwrap_or(1) & 0x0FFF;
    let tlvtype = spec.tlvtype.unwrap_or(0);
    let paylen = spec.paylen.unwrap_or(if tlvtype != 0 { 2 } else { 0 });
    let mut body = Vec::with_capacity(8 + usize::from(paylen) + payload_bytes.len());
    body.push((ver << 4) | (ackreq << 3) | (ackrsp << 2) | (uir << 1) | mflag);
    body.push(fn_num << 1);
    let mid = (sid << 12) | (opcode << 10) | aid;
    body.extend_from_slice(&mid.to_be_bytes());
    body.extend_from_slice(&tid.to_be_bytes());
    body.extend_from_slice(&paylen.to_be_bytes());
    if tlvtype != 0 {
        body.push(tlvtype);
        body.push(0);
    } else if paylen > 0 {
        body.resize(8 + usize::from(paylen), 0);
    }
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x8917,
        &body,
    ))
}
