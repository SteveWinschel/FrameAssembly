//! ITU-T H.245 Multimedia Control (`h245`) Layer 7 wire payload builder.
//!
//! Standard: ITU-T Recommendation H.245 (Control Protocol for Multimedia Communication).

use alloc::vec::Vec;

use crate::ast::H245Spec;
use crate::builders::WireContext;

/// Builds an `h245` wire payload from `spec` and `payload_bytes`.
pub fn build_h245_payload(
    _ctx: &WireContext<'_>,
    spec: &H245Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let per_default = [
        ((spec.pdutype.unwrap_or(1) & 0x03) << 5) | (spec.msgchoice.unwrap_or(1) & 0x1F),
        spec.decision.unwrap_or(0) & 0x01,
    ];
    let per = spec.perbytes.as_deref().unwrap_or(&per_default);
    let tpkt = spec.tpkt.unwrap_or(true);
    let mut out = Vec::with_capacity(if tpkt { 4 } else { 0 } + per.len() + payload_bytes.len());
    if tpkt {
        let total = u16::try_from(4usize.saturating_add(per.len())).unwrap_or(u16::MAX);
        out.extend_from_slice(&[0x03, 0x00]);
        out.extend_from_slice(&total.to_be_bytes());
    }
    out.extend_from_slice(per);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
