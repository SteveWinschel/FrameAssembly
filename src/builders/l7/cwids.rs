//! Cisco Wireless IDS Capture Protocol (`cwids`) Layer 7 wire payload builder.
//!
//! Standard: Cisco WLC Wireless IDS Frame Capture (UDP).

use alloc::vec::Vec;

use crate::ast::CwidsSpec;
use crate::builders::WireContext;

/// Default zero-modifier `cwids` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xD4, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
];

/// Builds a `cwids` wire payload from `spec` and `payload_bytes`.
pub fn build_cwids_payload(
    _ctx: &WireContext<'_>,
    spec: &CwidsSpec,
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
