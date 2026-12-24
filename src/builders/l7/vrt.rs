//! VITA 49 VITA Radio Transport (VRT) (`vrt`) Layer 7 wire payload builder.
//!
//! Standard: ANSI/VITA 49.0-2007 Radio Transport Standard (UDP 4991).

use alloc::vec::Vec;

use crate::ast::VrtSpec;
use crate::builders::WireContext;

/// Default zero-modifier `vrt` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x10, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `vrt` wire payload from `spec` and `payload_bytes`.
pub fn build_vrt_payload(_ctx: &WireContext<'_>, spec: &VrtSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
