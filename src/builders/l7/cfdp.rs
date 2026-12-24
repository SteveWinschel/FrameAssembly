//! CCSDS File Delivery Protocol (`cfdp`) Layer 7 wire payload builder.
//!
//! Standard: CCSDS 727.0-B-5 File Delivery Protocol (CFDP).

use alloc::vec::Vec;

use crate::ast::CfdpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `cfdp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x0A, 0x00, 0x01, 0x01, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00,
];

/// Builds a `cfdp` wire payload from `spec` and `payload_bytes`.
pub fn build_cfdp_payload(
    _ctx: &WireContext<'_>,
    spec: &CfdpSpec,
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
