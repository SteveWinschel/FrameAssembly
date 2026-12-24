//! Terrestrial Trunked Radio (TETRA) (`tetra`) wire payload builder.
//!
//! Standard: ETSI EN 300 392-2 TETRA over UDP (UDP 7074).

use alloc::vec::Vec;

use crate::ast::TetraSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tetra` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0u8; 20];

/// Builds a `tetra` wire payload from `spec` and `payload_bytes`.
pub fn build_tetra_payload(
    _ctx: &WireContext<'_>,
    spec: &TetraSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TetraSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut hdr = [0u8; 20];
    hdr[0] = ((spec.channeltype.unwrap_or(0) & 0x0f) << 4) | (spec.pdutype.unwrap_or(0) & 0x07);
    hdr[1] = spec.addrtype.unwrap_or(0);
    let ssi = spec.ssi.unwrap_or(0) & 0x00ff_ffff;
    hdr[2] = (ssi >> 16) as u8;
    hdr[3] = (ssi >> 8) as u8;
    hdr[4] = ssi as u8;
    hdr[5..7].copy_from_slice(&spec.mcc.unwrap_or(0).to_be_bytes());
    hdr[7..9].copy_from_slice(&spec.mnc.unwrap_or(0).to_be_bytes());
    hdr[9..11].copy_from_slice(&spec.la.unwrap_or(0).to_be_bytes());
    hdr[11] = spec.colourcode.unwrap_or(0);
    hdr[12] = spec.timeslot.unwrap_or(1);
    hdr[13] = spec.framenum.unwrap_or(1);

    let extra = spec.bodyhex.as_deref().unwrap_or(&[]);
    let mut out = Vec::with_capacity(20 + extra.len() + payload_bytes.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(extra);
    out.extend_from_slice(payload_bytes);
    out
}
