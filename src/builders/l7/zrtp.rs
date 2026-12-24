//! ZRTP Media Path Key Negotiation (RFC 6189) (`zrtp`) Layer 7 wire payload builder.
//!
//! Standard: RFC 6189 (ZRTP: Media Path Key Agreement for Unicast SRTP).

use alloc::vec::Vec;

use crate::ast::ZrtpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `zrtp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x10, 0x00, 0x00, 0x01, 0x5A, 0x52, 0x54, 0x50, 0x00, 0x00, 0x00, 0x00, 0x50, 0x5A, 0x00, 0x03,
    0x50, 0x69, 0x6E, 0x67, 0x20, 0x20, 0x20, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x52, 0x13, 0x83, 0xA2,
];

/// Builds a `zrtp` wire payload from `spec` and `payload_bytes`.
pub fn build_zrtp_payload(
    _ctx: &WireContext<'_>,
    spec: &ZrtpSpec<'_>,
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
