//! CCSDS Space Packet Protocol (`ccsds`) Layer 7 wire payload builder.
//!
//! Standard: CCSDS 133.0-B-2 Space Packet Protocol.

use alloc::vec::Vec;

use crate::ast::CcsdsSpec;
use crate::builders::WireContext;

/// Default 10-byte space packet user data.
pub(crate) const DEFAULT_USER_DATA: &[u8] = &[0u8; 10];

/// Builds a `ccsds` wire payload from `spec` and `payload_bytes`.
pub fn build_ccsds_payload(
    _ctx: &WireContext<'_>,
    spec: &CcsdsSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = u16::from(spec.version.unwrap_or(0) & 0x07);
    let pkttype = u16::from(spec.pkttype.unwrap_or(0) & 0x01);
    let sechdr = u16::from(spec.sechdrflag.unwrap_or(false));
    let apid = spec.apid.unwrap_or(1) & 0x07FF;
    let w0 = (version << 13) | (pkttype << 12) | (sechdr << 11) | apid;
    let seqflags = u16::from(spec.seqflags.unwrap_or(3) & 0x03);
    let seqcount = spec.seqcount.unwrap_or(0) & 0x3FFF;
    let w1 = (seqflags << 14) | seqcount;
    let body = spec.body.as_deref().unwrap_or(DEFAULT_USER_DATA);
    let datalen = spec
        .datalen
        .unwrap_or_else(|| u16::try_from(body.len().saturating_sub(1)).unwrap_or(0));

    let mut out = Vec::with_capacity(6 + body.len() + payload_bytes.len());
    out.extend_from_slice(&w0.to_be_bytes());
    out.extend_from_slice(&w1.to_be_bytes());
    out.extend_from_slice(&datalen.to_be_bytes());
    out.extend_from_slice(body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
