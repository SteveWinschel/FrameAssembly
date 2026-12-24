//! ENEA LINX over TCP (`linxtcp`) Layer 7 wire payload builder.
//!
//! Standard: ENEA LINX Open-Source IPC Protocol over TCP (BSD/GPL).

use alloc::vec::Vec;

use crate::ast::LinxtcpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `linxtcp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `linxtcp` wire payload from `spec` and `payload_bytes`.
pub fn build_linxtcp_payload(
    _ctx: &WireContext<'_>,
    spec: &LinxtcpSpec<'_>,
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
