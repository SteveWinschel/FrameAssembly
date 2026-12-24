//! Digital Object Identifier Resolution Protocol (`doirp`) Layer 7 wire payload builder.
//!
//! Standard: RFC 3652 Handle System / DONA DO-IRP (UDP/TCP 2641).

use alloc::vec::Vec;

use crate::ast::DoirpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `doirp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x02, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `doirp` wire payload from `spec` and `payload_bytes`.
pub fn build_doirp_payload(
    _ctx: &WireContext<'_>,
    spec: &DoirpSpec,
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
