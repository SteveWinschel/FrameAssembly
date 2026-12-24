//! Novell Distributed Print System (NDPS) (`ndps`) wire payload builder.
//!
//! Standard: Novell Distributed Print System / ONC RPC (TCP 3014, 3016-3019, 3369).

use alloc::vec::Vec;

use crate::ast::NdpsSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ndps` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x80, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
    0x00, 0x01, 0x86, 0xa0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `ndps` wire payload from `spec` and `payload_bytes`.
pub fn build_ndps_payload(
    _ctx: &WireContext<'_>,
    spec: &NdpsSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == NdpsSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let lastfrag = spec.lastfrag.unwrap_or(true);
    let credflavor = spec.credflavor.unwrap_or(0);
    let verfflavor = spec.verfflavor.unwrap_or(0);
    let bodyhex = spec.bodyhex.as_deref().unwrap_or(&[]);
    let has_ext = credflavor != 0 || verfflavor != 0 || !bodyhex.is_empty();

    let mut inner = Vec::with_capacity(24 + if has_ext { 16 + bodyhex.len() } else { 0 });
    inner.extend_from_slice(&spec.xid.unwrap_or(1).to_be_bytes());
    inner.extend_from_slice(&spec.msgtype.unwrap_or(0).to_be_bytes());
    inner.extend_from_slice(&spec.rpcver.unwrap_or(2).to_be_bytes());
    inner.extend_from_slice(&spec.program.unwrap_or(100_000).to_be_bytes());
    inner.extend_from_slice(&spec.progver.unwrap_or(1).to_be_bytes());
    inner.extend_from_slice(&spec.proc.unwrap_or(0).to_be_bytes());
    if has_ext {
        inner.extend_from_slice(&credflavor.to_be_bytes());
        inner.extend_from_slice(&0u32.to_be_bytes());
        inner.extend_from_slice(&verfflavor.to_be_bytes());
        inner.extend_from_slice(&0u32.to_be_bytes());
        inner.extend_from_slice(bodyhex);
    }

    let rm = (if lastfrag { 0x8000_0000u32 } else { 0 }) | (inner.len() as u32 & 0x7FFF_FFFF);
    let mut out = Vec::with_capacity(4 + inner.len() + payload_bytes.len());
    out.extend_from_slice(&rm.to_be_bytes());
    out.extend_from_slice(&inner);
    out.extend_from_slice(payload_bytes);
    out
}
