//! VITA 49 VITA Radio Transport (VRT) (`vrt`) Layer 7 wire payload builder.
//!
//! Standard: ANSI/VITA 49.0-2007 Radio Transport Standard (UDP 4991).

use alloc::vec::Vec;

use crate::ast::VrtSpec;
use crate::builders::WireContext;

/// Default zero-modifier `vrt` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x10, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default 8-byte zero IF signal sample payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 8];

/// Builds a `vrt` wire payload from `spec` and `payload_bytes`.
pub fn build_vrt_payload(_ctx: &WireContext<'_>, spec: &VrtSpec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == VrtSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let pkttype = spec.pkttype.unwrap_or(1) & 0x0F;
    let cidflag = spec.cidflag.unwrap_or(false);
    let tflag = spec.tflag.unwrap_or(false);
    let tsmflag = spec.tsmflag.unwrap_or(false);
    let tsi = spec.tsi.unwrap_or(if spec.tsint.is_some() { 1 } else { 0 }) & 0x03;
    let tsf = spec.tsf.unwrap_or(0) & 0x03;
    let pktcnt = spec.pktcnt.unwrap_or(0) & 0x0F;
    let has_stream_id = matches!(pkttype, 1 | 3 | 4 | 5 | 6 | 7);
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);

    let total_len = 4usize
        .saturating_add(if has_stream_id { 4 } else { 0 })
        .saturating_add(if cidflag { 8 } else { 0 })
        .saturating_add(if tsi != 0 { 4 } else { 0 })
        .saturating_add(if tsf != 0 { 8 } else { 0 })
        .saturating_add(data.len())
        .saturating_add(payload_bytes.len())
        .saturating_add(if tflag { 4 } else { 0 });
    let wordlen = spec
        .wordlen
        .unwrap_or_else(|| u16::try_from(total_len.div_ceil(4)).unwrap_or(u16::MAX));

    let hdr = (u32::from(pkttype) << 28)
        | (u32::from(cidflag) << 27)
        | (u32::from(tflag) << 26)
        | (u32::from(tsmflag) << 24)
        | (u32::from(tsi) << 22)
        | (u32::from(tsf) << 20)
        | (u32::from(pktcnt) << 16)
        | u32::from(wordlen);

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&hdr.to_be_bytes());
    if has_stream_id {
        out.extend_from_slice(&spec.streamid.unwrap_or(1).to_be_bytes());
    }
    if cidflag {
        out.extend_from_slice(&[0u8; 8]);
    }
    if tsi != 0 {
        out.extend_from_slice(&spec.tsint.unwrap_or(0).to_be_bytes());
    }
    if tsf != 0 {
        out.extend_from_slice(&[0u8; 8]);
    }
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    if tflag {
        out.extend_from_slice(&[0u8; 4]);
    }
    out
}
