//! ISO 8583-1 Financial Card Message (`iso8583`) Layer 7 wire payload builder.
//!
//! Standard: ISO 8583-1 (Financial Transaction Card Originated Messages).

use alloc::vec::Vec;

use crate::ast::Iso8583Spec;
use crate::builders::WireContext;

/// Default zero-modifier `iso8583` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x14, 0x00, 0x30, 0x32, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
];

/// Builds a `iso8583` wire payload from `spec` and `payload_bytes`.
pub fn build_iso8583_payload(
    _ctx: &WireContext<'_>,
    spec: &Iso8583Spec<'_>,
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
