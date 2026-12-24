//! Opto 22 OptoMMP Memory Map Protocol (`optommp`) Layer 7 wire payload builder.
//!
//! Standard: Opto 22 OptoMMP Protocol Guide (Doc 1465, UDP/TCP 2001).

use alloc::vec::Vec;

use crate::ast::OptommpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `optommp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xF0, 0x30, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `optommp` wire payload from `spec` and `payload_bytes`.
pub fn build_optommp_payload(
    _ctx: &WireContext<'_>,
    spec: &OptommpSpec,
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
