//! UDP Encapsulation of IPsec Packets (NAT-T) (`udpencap`) Layer 3 wire payload builder.
//!
//! Standard: RFC 3948 (UDP port 4500, non-zero SPI).

use alloc::vec::Vec;

use crate::ast::UdpencapSpec;
use crate::builders::WireContext;

/// Default zero-modifier `udpencap` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `udpencap` wire payload from `spec` and `payload_bytes`.
pub fn build_udpencap_payload(
    _ctx: &WireContext<'_>,
    spec: &UdpencapSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let spi = spec.spi.unwrap_or(0x1122_3344);
    let seq = spec.seq.unwrap_or(1);
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(&spi.to_be_bytes());
    body.extend_from_slice(&seq.to_be_bytes());
    body.extend_from_slice(&DEFAULT_BODY[8..]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
