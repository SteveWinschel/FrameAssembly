//! MPLS CESoPSN Pseudowire over UDP (RFC 5086) (`pwcesopsn`) Layer 7 wire payload builder.
//!
//! Standard: RFC 5086 (CESoPSN, Structure-Aware TDM Circuit Emulation).

use alloc::vec::Vec;

use crate::ast::PwcesopsnSpec;
use crate::builders::WireContext;

/// Default zero-modifier `pwcesopsn` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Builds a `pwcesopsn` wire payload from `spec` and `payload_bytes`.
pub fn build_pwcesopsn_payload(
    _ctx: &WireContext<'_>,
    spec: &PwcesopsnSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let bits03 = spec.bits03.unwrap_or(0) & 0x0F;
    let lm = spec.lm.unwrap_or(0) & 0x03;
    let rbit = spec.rbit.unwrap_or(false);
    let frag = spec.frag.unwrap_or(0) & 0x03;
    let length = spec.length.unwrap_or(0) & 0x3F;
    let seqno = spec.seqno.unwrap_or(1);
    let data = spec.data.as_deref().unwrap_or(&DEFAULT_BODY[4..]);
    let b0 = (bits03 << 4) | ((lm & 0x02) << 2) | (u8::from(rbit) << 2) | (lm & 0x01);
    let b1 = (frag << 6) | length;
    let mut body = Vec::with_capacity(4 + data.len() + payload_bytes.len());
    body.push(b0);
    body.push(b1);
    body.extend_from_slice(&seqno.to_be_bytes());
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
