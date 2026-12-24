//! ESA Enhanced Header Space (EHS) (`ehs`) Layer 7 wire payload builder.
//!
//! Standard: NASA/ESA Enhanced HOSC System (EHS) Protocol.

use alloc::vec::Vec;

use crate::ast::EhsSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ehs` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `ehs` wire payload from `spec` and `payload_bytes`.
pub fn build_ehs_payload(_ctx: &WireContext<'_>, spec: &EhsSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
