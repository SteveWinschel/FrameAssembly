//! ITU-T Q.921 LAPD over UDP (`lapd`) Layer 7 wire payload builder.
//!
//! Standard: ITU-T Recommendation Q.921 (LAPD carried over UDP).

use alloc::vec::Vec;

use crate::ast::LapdSpec;
use crate::builders::WireContext;

/// Builds a `lapd` wire payload from `spec` and `payload_bytes`.
pub fn build_lapd_payload(
    _ctx: &WireContext<'_>,
    spec: &LapdSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let sapi = spec.sapi.unwrap_or(0) & 0x3F;
    let cr = spec.cr.unwrap_or(true);
    let tei = spec.tei.unwrap_or(0) & 0x7F;
    let ftype = spec.ftype.unwrap_or(1);
    let sendseq = spec.sendseq.unwrap_or(0) & 0x7F;
    let nr = spec.nr.unwrap_or(0) & 0x7F;
    let pf = spec.pf.unwrap_or(false);
    let l3bytes = spec.l3bytes.as_deref().unwrap_or(&[]);

    let mut out = Vec::with_capacity(4 + l3bytes.len() + payload_bytes.len());
    out.push((sapi << 2) | (u8::from(cr) << 1));
    out.push((tei << 1) | 0x01);
    match ftype {
        0 => {
            out.push(sendseq << 1);
            out.push((nr << 1) | u8::from(pf));
        }
        2 => {
            out.push(0x03 | (u8::from(pf) << 4));
        }
        _ => {
            out.push(0x01);
            out.push((nr << 1) | u8::from(pf));
        }
    }
    out.extend_from_slice(l3bytes);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
