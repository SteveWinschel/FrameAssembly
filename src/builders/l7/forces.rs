//! IETF ForCES Protocol (`forces`) Layer 7 wire payload builder.
//!
//! Standard: RFC 5810 Forwarding and Control Element Separation.

use alloc::vec::Vec;

use crate::ast::ForcesSpec;
use crate::builders::WireContext;

/// Default zero-modifier `forces` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x10, 0x06, 0x00, 0x07, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x04,
];

/// Builds a `forces` wire payload from `spec` and `payload_bytes`.
pub fn build_forces_payload(
    _ctx: &WireContext<'_>,
    spec: &ForcesSpec,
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
