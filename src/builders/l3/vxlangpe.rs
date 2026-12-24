//! VXLAN Generic Protocol Extension (VXLAN-GPE) (`vxlangpe`) Layer 3 wire payload builder.
//!
//! Standard: draft-ietf-nvo3-vxlan-gpe-13 (IANA UDP 4790).

use alloc::vec::Vec;

use crate::ast::VxlangpeSpec;
use crate::builders::WireContext;

/// Default zero-modifier `vxlangpe` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x0C, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x45, 0x00, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00,
    0x40, 0x11, 0x66, 0xCE, 0x0A, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x02, 0x04, 0xD2, 0x16, 0x2E,
    0x00, 0x08, 0x00, 0x00,
];

/// Builds a `vxlangpe` wire payload from `spec` and `payload_bytes`.
pub fn build_vxlangpe_payload(
    _ctx: &WireContext<'_>,
    spec: &VxlangpeSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ver = spec.ver.unwrap_or(0) & 0x03;
    let ibit = spec.ibit.unwrap_or(true);
    let pbit = spec.pbit.unwrap_or(true);
    let bbit = spec.bbit.unwrap_or(false);
    let obit = spec.obit.unwrap_or(false);
    let nxtproto = spec.nxtproto.unwrap_or(1);
    let vni = spec.vni.unwrap_or(1) & 0x00FF_FFFF;
    let flags = (ver << 6)
        | (u8::from(ibit) << 3)
        | (u8::from(pbit) << 2)
        | (u8::from(bbit) << 1)
        | u8::from(obit);
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.push(flags);
    body.push(0);
    body.push(0);
    body.push(nxtproto);
    let vb = vni.to_be_bytes();
    body.extend_from_slice(&vb[1..4]);
    body.push(0);
    body.extend_from_slice(&DEFAULT_BODY[8..]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
