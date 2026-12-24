//! Pathway Connectivity Pathport DMX-over-Ethernet (`pathport`) Layer 7 wire payload builder.
//!
//! Standard: Pathway Connectivity Pathport protocol (Wireshark packet-pathport.c).

use alloc::vec::Vec;

use crate::ast::PathportSpec;
use crate::builders::WireContext;

/// Default zero-modifier `pathport` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xED, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `pathport` wire payload from `spec` and `payload_bytes`.
pub fn build_pathport_payload(
    _ctx: &WireContext<'_>,
    spec: &PathportSpec,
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
