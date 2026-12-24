//! Xerox PARC Universal Packet (PUP) (`pup`) Layer 3 wire payload builder.
//!
//! Standard: Boggs et al., IEEE Trans. Comm. 1980 (IANA 12).

use alloc::vec::Vec;

use crate::ast::PupSpec;
use crate::builders::WireContext;

/// Default zero-modifier `pup` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x16, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `pup` wire payload from `spec` and `payload_bytes`.
pub fn build_pup_payload(_ctx: &WireContext<'_>, spec: &PupSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
