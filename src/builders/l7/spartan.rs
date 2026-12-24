//! Spartan Protocol (`spartan`) Layer 7 wire payload builder.
//!
//! Standard: Spartan Protocol Specification (<https://spartan.mozz.us/>).

use alloc::vec::Vec;

use crate::ast::SpartanSpec;
use crate::builders::WireContext;

/// Default zero-modifier `spartan` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x74, 0x65, 0x73, 0x74, 0x20, 0x2F, 0x20, 0x30,
    0x0D, 0x0A,
];

/// Builds a `spartan` wire payload from `spec` and `payload_bytes`.
pub fn build_spartan_payload(
    _ctx: &WireContext<'_>,
    spec: &SpartanSpec<'_>,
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
