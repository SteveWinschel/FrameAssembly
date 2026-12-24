//! B.A.T.M.A.N. Layer 3 Gateway Tunnel (`batgw`) Layer 3 wire payload builder.
//!
//! Standard: draft-wunderlich-openmesh-manet-routing-00 GW Tunnel (UDP 4306).

use alloc::vec::Vec;

use crate::ast::BatgwSpec;
use crate::builders::WireContext;

/// Default zero-modifier `batgw` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x45, 0x00, 0x00, 0x1C, 0x00, 0x01, 0x40, 0x00, 0x40, 0x11, 0x26, 0xCE, 0x0A, 0x00, 0x00,
    0x01, 0x0A, 0x00, 0x00, 0x02, 0x04, 0xD2, 0x16, 0x2E, 0x00, 0x08, 0x00, 0x00,
];

/// Builds a `batgw` wire payload from `spec` and `payload_bytes`.
pub fn build_batgw_payload(
    _ctx: &WireContext<'_>,
    spec: &BatgwSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let gwtype = spec.gwtype.unwrap_or(1);
    let inner = spec.innerip.as_deref().unwrap_or(&DEFAULT_BODY[1..]);
    let mut body = Vec::with_capacity(1 + inner.len() + payload_bytes.len());
    body.push(gwtype);
    body.extend_from_slice(inner);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
