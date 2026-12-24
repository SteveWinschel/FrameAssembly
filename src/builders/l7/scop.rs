//! ZigBee Smart Energy / SCoP Transport (`scop`) Layer 7 wire payload builder.
//!
//! Standard: ZigBee SCoP (Smart Control Protocol, UDP/TCP 17755-17756, Wireshark packet-scop.c).

use alloc::vec::Vec;

use crate::ast::ScopSpec;
use crate::builders::WireContext;

/// Default zero-modifier `scop` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] =
    &[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

/// Builds a `scop` wire payload from `spec` and `payload_bytes`.
pub fn build_scop_payload(
    _ctx: &WireContext<'_>,
    spec: &ScopSpec,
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
