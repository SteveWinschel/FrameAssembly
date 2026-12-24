//! MPLS SAToP Pseudowire over UDP (RFC 4553) (`pwsatopcw`) Layer 7 wire payload builder.
//!
//! Standard: RFC 4553 (SAToP, Structure-Agnostic TDM over Packet).

use alloc::vec::Vec;

use crate::ast::PwsatopcwSpec;
use crate::builders::WireContext;

/// Default zero-modifier `pwsatopcw` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Builds a `pwsatopcw` wire payload from `spec` and `payload_bytes`.
pub fn build_pwsatopcw_payload(
    _ctx: &WireContext<'_>,
    spec: &PwsatopcwSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let bits03 = spec.bits03.unwrap_or(0) & 0x0F;
    let flags = spec.flags.unwrap_or(0) & 0x0F;
    let length = spec.length.unwrap_or(0) & 0x3F;
    let seqno = spec.seqno.unwrap_or(1);
    let data = spec.data.as_deref().unwrap_or(&DEFAULT_BODY[4..]);
    let mut body = Vec::with_capacity(4 + data.len() + payload_bytes.len());
    body.push((bits03 << 4) | flags);
    body.push(length);
    body.extend_from_slice(&seqno.to_be_bytes());
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
