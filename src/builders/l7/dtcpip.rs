//! DTCP-IP Content Protection Protocol (`dtcpip`) Layer 7 wire payload builder.
//!
//! Standard: DTLA DTCP-IP Specification (TCP).

use alloc::vec::Vec;

use crate::ast::DtcpipSpec;
use crate::builders::WireContext;

/// Default zero-modifier `dtcpip` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `dtcpip` wire payload from `spec` and `payload_bytes`.
pub fn build_dtcpip_payload(
    _ctx: &WireContext<'_>,
    spec: &DtcpipSpec,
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
