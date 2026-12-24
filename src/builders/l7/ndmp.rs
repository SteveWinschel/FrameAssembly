//! Network Data Management Protocol (NDMP) (`ndmp`) wire payload builder.
//!
//! Standard: SNIA NDMP v4 Specification.

use alloc::vec::Vec;

use crate::ast::NdmpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ndmp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x80, 0x00, 0x00, 0x24, 0x00, 0x00, 0x00, 0x01, 0x65, 0x53, 0xf1, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x05, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `ndmp` wire payload from `spec` and `payload_bytes`.
pub fn build_ndmp_payload(
    _ctx: &WireContext<'_>,
    spec: &NdmpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == NdmpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let textreason = spec.textreason.unwrap_or("").as_bytes();
    let pad = (4 - (textreason.len() % 4)) % 4;
    let bodyhex = spec.bodyhex.as_deref().unwrap_or(&[]);
    let lastfrag = spec.lastfrag.unwrap_or(true);

    let mut inner = Vec::with_capacity(36 + textreason.len() + pad + bodyhex.len());
    inner.extend_from_slice(&spec.ndmpseq.unwrap_or(1).to_be_bytes());
    inner.extend_from_slice(&spec.timestamp.unwrap_or(1_700_000_000).to_be_bytes());
    inner.extend_from_slice(&spec.msgtype.unwrap_or(0).to_be_bytes());
    inner.extend_from_slice(&spec.message.unwrap_or(1282).to_be_bytes());
    inner.extend_from_slice(&spec.replyseq.unwrap_or(0).to_be_bytes());
    inner.extend_from_slice(&spec.error.unwrap_or(0).to_be_bytes());
    inner.extend_from_slice(&spec.reason.unwrap_or(0).to_be_bytes());
    inner.extend_from_slice(&spec.ndmpver.unwrap_or(4).to_be_bytes());
    inner.extend_from_slice(&(textreason.len() as u32).to_be_bytes());
    inner.extend_from_slice(textreason);
    inner.resize(inner.len() + pad, 0);
    inner.extend_from_slice(bodyhex);

    let rm = (if lastfrag { 0x8000_0000u32 } else { 0 }) | (inner.len() as u32 & 0x7FFF_FFFF);
    let mut out = Vec::with_capacity(4 + inner.len() + payload_bytes.len());
    out.extend_from_slice(&rm.to_be_bytes());
    out.extend_from_slice(&inner);
    out.extend_from_slice(payload_bytes);
    out
}
