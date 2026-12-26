//! ITU-T H.223 Multiplex (`h223`) Layer 7 wire payload builder.
//!
//! Standard: ITU-T Recommendation H.223 (Annex A/B).

use alloc::vec::Vec;

use crate::ast::H223Spec;
use crate::builders::WireContext;

/// Builds an `h223` wire payload from `spec` and `payload_bytes`.
pub fn build_h223_payload(
    _ctx: &WireContext<'_>,
    spec: &H223Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let syncflag = spec.syncflag.unwrap_or(0xE14D);
    let mc = spec.mc.unwrap_or(0) & 0x0F;
    let mpl = spec.mpl.unwrap_or(1);

    let mut out = Vec::with_capacity(9 + payload_bytes.len());
    out.extend_from_slice(&syncflag.to_be_bytes());
    out.push(mc);
    out.push(mpl);
    if spec.vc.is_some() || spec.al2seq.is_some() {
        out.extend_from_slice(&spec.vc.unwrap_or(0).to_be_bytes());
        out.push(spec.al2seq.unwrap_or(0));
    } else {
        out.push(0x02);
        out.extend_from_slice(&syncflag.to_be_bytes());
    }
    out.extend_from_slice(&syncflag.to_be_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
