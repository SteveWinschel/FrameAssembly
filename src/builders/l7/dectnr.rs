//! DECT-2020 New Radio (NR+) (`dectnr`) Layer 7 wire payload builder.
//!
//! Standard: ETSI TS 103 636-4 DECT-2020 NR+ MAC/PHY.

use alloc::vec::Vec;

use crate::ast::DectnrSpec;
use crate::builders::WireContext;

/// Default 28-byte zero MAC PDU preserving the 32-byte default body.
pub(crate) const DEFAULT_MACPDU: &[u8] = &[0x00; 28];

/// Builds a `dectnr` wire payload from `spec` and `payload_bytes`.
pub fn build_dectnr_payload(
    _ctx: &WireContext<'_>,
    spec: &DectnrSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let hdrfmt = spec.hdrfmt.unwrap_or(0) & 0x07;
    let lentype = spec.lentype.unwrap_or(0) & 0x01;
    let pktlen = spec.pktlen.unwrap_or(0) & 0x0F;
    let macpdu = spec.macpdu.as_deref().unwrap_or(DEFAULT_MACPDU);
    let mut out = Vec::with_capacity(4 + macpdu.len() + payload_bytes.len());
    out.push((hdrfmt << 5) | (lentype << 4) | pktlen);
    out.push(spec.shortnwid.unwrap_or(0));
    out.extend_from_slice(&spec.txid.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(macpdu);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
