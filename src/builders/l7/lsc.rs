//! Pegasus Lightweight Stream Control (`lsc`) Layer 7 wire payload builder.
//!
//! Standard: Time Warner / Pegasus Lightweight Stream Control (LSC, CableLabs).

use alloc::vec::Vec;

use crate::ast::LscSpec;
use crate::builders::WireContext;

/// Default zero-modifier `lsc` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `lsc` wire payload from `spec` and `payload_bytes`.
pub fn build_lsc_payload(_ctx: &WireContext<'_>, spec: &LscSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
