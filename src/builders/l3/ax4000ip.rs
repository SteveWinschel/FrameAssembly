//! AX/4000 Test Block (`ax4000ip`) Layer 3 wire payload builder.
//!
//! Standard: Spirent AX/4000 Test Block (Wireshark epan/dissectors/packet-ax4000.c, IP 173 / UDP+TCP 3357).

use alloc::vec::Vec;

use crate::ast::Ax4000ipSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ax4000ip` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Builds a `ax4000ip` wire payload from `spec` and `payload_bytes`.
pub fn build_ax4000ip_payload(
    _ctx: &WireContext<'_>,
    spec: &Ax4000ipSpec,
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
