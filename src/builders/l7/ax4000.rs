//! Spirent AX/4000 Test Block (`ax4000`) Layer 7 wire payload builder.
//!
//! Standard: Spirent AX/4000 Broadband Test Block (UDP/TCP 3357).

use alloc::vec::Vec;

use crate::ast::Ax4000Spec;
use crate::builders::WireContext;

/// Default zero-modifier `ax4000` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
];

/// Builds an `ax4000` wire payload from `spec` and `payload_bytes`.
pub fn build_ax4000_payload(
    _ctx: &WireContext<'_>,
    spec: &Ax4000Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.push(spec.portid.unwrap_or(1));
    body.push(spec.chassis.unwrap_or(1));
    body.push(spec.fill.unwrap_or(0));
    body.push(spec.index.unwrap_or(0));
    body.extend_from_slice(&spec.timestamp.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.seqno.unwrap_or(1).to_be_bytes());
    body.extend_from_slice(&spec.crc.unwrap_or(0).to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
