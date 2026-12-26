//! IEC 60870-5-101 (`iec101`) Layer 7 wire payload builder.
//!
//! Standard: IEC 60870-5-101 Telecontrol Protocol (FT1.2 over TCP).

use alloc::vec::Vec;

use crate::ast::Iec101Spec;
use crate::builders::WireContext;

/// Builds an `iec101` FT1.2 variable-length frame payload from `spec` and `payload_bytes`.
pub fn build_iec101_payload(
    _ctx: &WireContext<'_>,
    spec: &Iec101Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ctrl = spec.ctrl.unwrap_or(0x49);
    let linkaddr = spec.linkaddr.unwrap_or(1);
    let typeid = spec.typeid.unwrap_or(100);
    let vsq = spec.vsq.unwrap_or(1);
    let cot = spec.cot.unwrap_or(6);
    let commonaddr = spec.commonaddr.unwrap_or(1);
    let ioa = spec.ioa.unwrap_or(0);
    let qoi = spec.qoi.unwrap_or(20);
    let wide = linkaddr > u16::from(u8::MAX)
        || cot > u16::from(u8::MAX)
        || commonaddr > u16::from(u8::MAX)
        || ioa > u32::from(u16::MAX);

    let mut body = Vec::with_capacity(if wide { 13 } else { 9 });
    body.push(ctrl);
    if wide {
        body.extend_from_slice(&linkaddr.to_le_bytes());
        body.push(typeid);
        body.push(vsq);
        body.extend_from_slice(&cot.to_le_bytes());
        body.extend_from_slice(&commonaddr.to_le_bytes());
        let ioa_le = ioa.to_le_bytes();
        body.extend_from_slice(&ioa_le[0..3]);
    } else {
        body.push(u8::try_from(linkaddr).unwrap_or(1));
        body.push(typeid);
        body.push(vsq);
        body.push(u8::try_from(cot).unwrap_or(6));
        body.push(u8::try_from(commonaddr).unwrap_or(1));
        let ioa_le = ioa.to_le_bytes();
        body.extend_from_slice(&ioa_le[0..2]);
    }
    body.push(qoi);

    let len = u8::try_from(body.len()).unwrap_or(0);
    let csum = body.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    let mut out = Vec::with_capacity(6 + body.len() + payload_bytes.len());
    out.extend_from_slice(&[0x68, len, len, 0x68]);
    out.extend_from_slice(&body);
    out.push(csum);
    out.push(0x16);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
