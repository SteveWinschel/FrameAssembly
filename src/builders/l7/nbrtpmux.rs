//! 3GPP Nb Interface RTP Multiplex (`nbrtpmux`) Layer 7 wire payload builder.
//!
//! Standard: 3GPP TS 29.414 (Nb Interface Data Transport / RTP Multiplexing).

use alloc::vec::Vec;

use crate::ast::NbrtpmuxSpec;
use crate::builders::WireContext;

/// Default 16-byte inner RTP payload placeholder.
pub(crate) const DEFAULT_RTP_DATA: [u8; 16] = [0x00; 16];

/// Builds a `nbrtpmux` wire payload from `spec` and `payload_bytes`.
pub fn build_nbrtpmux_payload(
    _ctx: &WireContext<'_>,
    spec: &NbrtpmuxSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let rtpdata = spec.rtpdata.as_deref().unwrap_or(&DEFAULT_RTP_DATA);
    let mut body = Vec::with_capacity(4 + rtpdata.len() + payload_bytes.len());
    let t_bit = u16::from(spec.compressed.unwrap_or(false)) << 15;
    let dst_field = t_bit | (spec.muxdstport.unwrap_or(4) & 0x7FFF);
    let r_bit = u16::from(spec.rbit.unwrap_or(false)) << 15;
    let src_field = r_bit | (spec.muxsrcport.unwrap_or(1) & 0x7FFF);
    body.extend_from_slice(&dst_field.to_be_bytes());
    body.extend_from_slice(&src_field.to_be_bytes());
    body.extend_from_slice(rtpdata);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
