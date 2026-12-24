//! Smart Message Language (SML) (`sml`) Layer 7 wire payload builder.
//!
//! Standard: BSI TR-03109 / DIN EN 62056 Smart Message Language (SML v1.04).

use alloc::vec::Vec;

use crate::ast::SmlSpec;
use crate::builders::WireContext;

/// Default zero-modifier `sml` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x1B, 0x1B, 0x1B, 0x1B, 0x01, 0x01, 0x01, 0x01, 0x76, 0x05, 0x01, 0x02, 0x03, 0x04, 0x62, 0x00,
    0x62, 0x00, 0x72, 0x63, 0x02, 0x01, 0x71, 0x01, 0x63, 0x00, 0x00, 0x00, 0x1B, 0x1B, 0x1B, 0x1B,
    0x1A, 0x00, 0x56, 0x0F,
];

/// Builds a `sml` wire payload from `spec` and `payload_bytes`.
pub fn build_sml_payload(
    _ctx: &WireContext<'_>,
    spec: &SmlSpec<'_>,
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
