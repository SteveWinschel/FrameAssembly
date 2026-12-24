//! Microsoft DeskTop PassThrough Protocol (`dtpt`) Layer 7 wire payload builder.
//!
//! Standard: Microsoft ActiveSync DTPT Protocol (TCP 5721).

use alloc::vec::Vec;

use crate::ast::DtptSpec;
use crate::builders::WireContext;

/// Default zero-modifier `dtpt` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Builds a `dtpt` wire payload from `spec` and `payload_bytes`.
pub fn build_dtpt_payload(
    _ctx: &WireContext<'_>,
    spec: &DtptSpec,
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
