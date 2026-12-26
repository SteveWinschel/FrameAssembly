//! IEC 60870-5-103 (`iec103`) Layer 7 wire payload builder.
//!
//! Standard: IEC 60870-5-103 Protection Equipment Companion Standard (FT1.2 over TCP).

use alloc::vec::Vec;

use crate::ast::Iec103Spec;
use crate::builders::WireContext;

/// Builds an `iec103` FT1.2 variable-length frame payload from `spec` and `payload_bytes`.
pub fn build_iec103_payload(
    _ctx: &WireContext<'_>,
    spec: &Iec103Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let body = [
        spec.ctrl.unwrap_or(0x49),
        spec.linkaddr.unwrap_or(1),
        spec.typeid.unwrap_or(7),
        spec.vsq.unwrap_or(0x81),
        spec.cot.unwrap_or(9),
        spec.asduaddr.unwrap_or(1),
        spec.functype.unwrap_or(0xFF),
        spec.infonum.unwrap_or(0),
        spec.scn.unwrap_or(0),
    ];
    let csum = body.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    let mut out = Vec::with_capacity(15 + payload_bytes.len());
    out.extend_from_slice(&[0x68, 0x09, 0x09, 0x68]);
    out.extend_from_slice(&body);
    out.push(csum);
    out.push(0x16);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
