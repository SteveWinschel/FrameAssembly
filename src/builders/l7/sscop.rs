//! ITU-T Q.2110 SSCOP over UDP (`sscop`) Layer 7 wire payload builder.
//!
//! Standard: ITU-T Recommendation Q.2110 (SSCOP).

use alloc::vec::Vec;

use crate::ast::SscopSpec;
use crate::builders::WireContext;

/// Default zero-modifier `sscop` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08];

/// Builds a `sscop` wire payload from `spec` and `payload_bytes`.
pub fn build_sscop_payload(
    _ctx: &WireContext<'_>,
    spec: &SscopSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SscopSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(&[]);
    let mr = spec.mr.unwrap_or(0) & 0x00FF_FFFF;
    let seqno = spec.seqno.unwrap_or(0) & 0x00FF_FFFF;
    let padlen = spec.padlen.unwrap_or(0) & 0x03;
    let pdutype = spec.pdutype.unwrap_or(8) & 0x0F;

    let mut out = Vec::with_capacity(data.len() + 8 + payload_bytes.len());
    out.extend_from_slice(data);
    out.extend_from_slice(&mr.to_be_bytes());
    out.extend_from_slice(&seqno.to_be_bytes()[1..4]);
    out.push((padlen << 6) | pdutype);
    out.extend_from_slice(payload_bytes);
    out
}
