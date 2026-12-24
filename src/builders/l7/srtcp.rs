//! Secure RTCP (RFC 3711 SRTCP) (`srtcp`) Layer 7 wire payload builder.
//!
//! Standard: RFC 3711 (The Secure Real-time Transport Protocol - SRTCP).

use alloc::vec::Vec;

use crate::ast::SrtcpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `srtcp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x80, 0xC8, 0x00, 0x06, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `srtcp` wire payload from `spec` and `payload_bytes`.
pub fn build_srtcp_payload(
    _ctx: &WireContext<'_>,
    spec: &SrtcpSpec,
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
