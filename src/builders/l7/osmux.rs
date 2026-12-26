//! Osmocom Osmux AMR Multiplexing (`osmux`) Layer 7 wire payload builder.
//!
//! Standard: Osmocom libosmo-netif Osmux Wire Format (UDP 1984).

use alloc::vec::Vec;

use crate::ast::OsmuxSpec;
use crate::builders::WireContext;

/// Default 12-byte AMR/dummy payload placeholder.
pub(crate) const DEFAULT_DATA: [u8; 12] = [0x00; 12];

/// Builds a `osmux` wire payload from `spec` and `payload_bytes`.
pub fn build_osmux_payload(
    _ctx: &WireContext<'_>,
    spec: &OsmuxSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref().unwrap_or(&DEFAULT_DATA);
    let mut body = Vec::with_capacity(4 + data.len() + payload_bytes.len());
    let b0 = (u8::from(spec.rtpm.unwrap_or(false)) << 7)
        | ((spec.ft.unwrap_or(2) & 0x03) << 5)
        | ((spec.ctr.unwrap_or(0) & 0x07) << 2)
        | (u8::from(spec.amrf.unwrap_or(false)) << 1)
        | u8::from(spec.amrq.unwrap_or(false));
    body.push(b0);
    body.push(spec.seqnum.unwrap_or(1));
    body.push(spec.cid.unwrap_or(1));
    let b3 = ((spec.amrcmr.unwrap_or(0) & 0x0F) << 4) | (spec.amrft.unwrap_or(0) & 0x0F);
    body.push(b3);
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
