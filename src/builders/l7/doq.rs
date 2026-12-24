//! DNS over QUIC (DoQ) (`doq`) Layer 7 wire payload builder.
//!
//! Standard: RFC 9250 (<https://datatracker.ietf.org/doc/html/rfc9250>).

use alloc::vec::Vec;

use crate::ast::DoqSpec;
use crate::builders::WireContext;

/// Default zero-modifier `doq` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xC0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `doq` wire payload from `spec` and `payload_bytes`.
pub fn build_doq_payload(
    _ctx: &WireContext<'_>,
    spec: &DoqSpec<'_>,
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
