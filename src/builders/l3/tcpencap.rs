//! TCP Encapsulation of IPsec Packets (`tcpencap`) Layer 3 wire payload builder.
//!
//! Standard: RFC 8229 (TCP port 4500).

use alloc::vec::Vec;

use crate::ast::TcpencapSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tcpencap` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x1A, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `tcpencap` wire payload from `spec` and `payload_bytes`.
pub fn build_tcpencap_payload(
    _ctx: &WireContext<'_>,
    spec: &TcpencapSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let spi = spec.spi.unwrap_or(0x1122_3344);
    let seq = spec.seq.unwrap_or(1);
    let total = DEFAULT_BODY.len().saturating_add(payload_bytes.len());
    let mut body = Vec::with_capacity(total);
    body.extend_from_slice(&(u16::try_from(total).unwrap_or(u16::MAX)).to_be_bytes());
    body.extend_from_slice(&spi.to_be_bytes());
    body.extend_from_slice(&seq.to_be_bytes());
    body.extend_from_slice(&DEFAULT_BODY[10..]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
