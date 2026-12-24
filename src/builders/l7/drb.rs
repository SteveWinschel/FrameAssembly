//! Distributed Ruby (DRb) Protocol (`drb`) Layer 7 wire payload builder.
//!
//! Standard: Ruby Standard Library DRb Wire Protocol (TCP 8787).

use alloc::vec::Vec;

use crate::ast::DrbSpec;
use crate::builders::WireContext;

/// Default zero-modifier `drb` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x03, 0x04, 0x08, 0x30, 0x00, 0x00, 0x00, 0x03, 0x04, 0x08, 0x30, 0x00, 0x00,
    0x00, 0x03, 0x04, 0x08, 0x30, 0x00, 0x00, 0x00, 0x03, 0x04, 0x08, 0x30,
];

/// Builds a `drb` wire payload from `spec` and `payload_bytes`.
pub fn build_drb_payload(_ctx: &WireContext<'_>, spec: &DrbSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
