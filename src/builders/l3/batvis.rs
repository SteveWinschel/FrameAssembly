//! B.A.T.M.A.N. Layer 3 Visualization (`batvis`) Layer 3 wire payload builder.
//!
//! Standard: draft-wunderlich-openmesh-manet-routing-00 VIS (UDP 4307).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::BatvisSpec;
use crate::builders::WireContext;

/// Default zero-modifier `batvis` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x0A, 0x00, 0x00, 0x01, 0x17, 0x00, 0xFF];

/// Builds a `batvis` wire payload from `spec` and `payload_bytes`.
pub fn build_batvis_payload(
    _ctx: &WireContext<'_>,
    spec: &BatvisSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let sender = match spec.senderip {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => [10, 0, 0, 1],
    };
    let visver = spec.visver.unwrap_or(23);
    let gwflags = spec.gwflags.unwrap_or(0);
    let tqmax = spec.tqmax.unwrap_or(255);
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(&sender);
    body.push(visver);
    body.push(gwflags);
    body.push(tqmax);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
