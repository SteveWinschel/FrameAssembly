//! iWARP MPA (`iwarpmpa`) Layer 7 wire payload builder.
//!
//! Standard: RFC 5044 (Marker PDU Aligned Framing for TCP Specification).

use alloc::vec::Vec;

use crate::ast::IwarpmpaSpec;
use crate::builders::WireContext;

/// Default zero-modifier `iwarpmpa` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x4D, 0x50, 0x41, 0x20, 0x49, 0x44, 0x20, 0x52, 0x65, 0x71, 0x20, 0x46, 0x72, 0x61, 0x6D, 0x65,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `iwarpmpa` wire payload from `spec` and `payload_bytes`.
pub fn build_iwarpmpa_payload(
    _ctx: &WireContext<'_>,
    spec: &IwarpmpaSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
