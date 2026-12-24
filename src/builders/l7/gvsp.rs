//! GigE Vision Streaming Protocol (`gvsp`) Layer 7 wire payload builder.
//!
//! Standard: AIA GigE Vision Standard 2.0 (GVSP, UDP 20202).

use alloc::vec::Vec;

use crate::ast::GvspSpec;
use crate::builders::WireContext;

/// Default zero-modifier `gvsp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `gvsp` wire payload from `spec` and `payload_bytes`.
pub fn build_gvsp_payload(
    _ctx: &WireContext<'_>,
    spec: &GvspSpec,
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
