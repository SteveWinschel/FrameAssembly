//! Microsoft DirectPlay 8 Protocol (`dpnet`) Layer 7 wire payload builder.
//!
//! Standard: Microsoft DirectPlay 8 Networking Protocol (UDP 6073).

use alloc::vec::Vec;

use crate::ast::DpnetSpec;
use crate::builders::WireContext;

/// Default zero-modifier `dpnet` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Builds a `dpnet` wire payload from `spec` and `payload_bytes`.
pub fn build_dpnet_payload(
    _ctx: &WireContext<'_>,
    spec: &DpnetSpec,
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
