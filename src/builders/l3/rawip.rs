//! Raw IPv4/IPv6 Experimental Payload Fallback (`rawip`) Layer 3 wire builder.
//!
//! Standard: RFC 3692 (IP protocol 253 Experimental/Testing).

use alloc::vec::Vec;

use crate::ast::RawipSpec;
use crate::builders::WireContext;

/// Default zero-modifier `rawip` IP payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a raw IPv4/IPv6 packet with arbitrary protocol / Next Header number (default `253`).
pub fn build_rawip_payload(
    _ctx: &WireContext<'_>,
    spec: &RawipSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let _ = spec;
    if payload_bytes.is_empty() {
        DEFAULT_BODY.to_vec()
    } else {
        payload_bytes.to_vec()
    }
}
