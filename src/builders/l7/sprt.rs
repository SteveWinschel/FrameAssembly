//! ITU-T V.150.1 Simple Packet Relay Transport (SPRT) (`sprt`) Layer 7 wire payload builder.
//!
//! Standard: ITU-T Recommendation V.150.1 (SPRT).

use alloc::vec::Vec;

use crate::ast::SprtSpec;
use crate::builders::WireContext;

/// Default zero-modifier `sprt` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];

/// Default 2-byte zero relay payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0x00, 0x00];

/// Builds a `sprt` wire payload from `spec` and `payload_bytes`.
pub fn build_sprt_payload(
    _ctx: &WireContext<'_>,
    spec: &SprtSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SprtSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let tc_sn =
        ((u16::from(spec.tchan.unwrap_or(0) & 0x03)) << 14) | (spec.seqno.unwrap_or(1) & 0x3FFF);
    let mut out = Vec::with_capacity(6 + data.len() + payload_bytes.len());
    out.push(spec.ssid.unwrap_or(0) & 0x7F);
    out.push(spec.pt.unwrap_or(1) & 0x7F);
    out.extend_from_slice(&tc_sn.to_be_bytes());
    out.push((spec.noa.unwrap_or(0) & 0x03) << 6);
    out.push(0x00);
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
