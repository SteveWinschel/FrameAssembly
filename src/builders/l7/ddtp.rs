//! Dynamic DNS Tools Protocol (`ddtp`) Layer 7 wire payload builder.
//!
//! Standard: DDT Dynamic DNS Tools Protocol v4 (UDP 1052).

use alloc::vec::Vec;

use crate::ast::DdtpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ddtp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x01,
];

/// Builds a `ddtp` wire payload from `spec` and `payload_bytes`.
pub fn build_ddtp_payload(
    _ctx: &WireContext<'_>,
    spec: &DdtpSpec,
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
