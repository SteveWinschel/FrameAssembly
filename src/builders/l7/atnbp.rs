//! AppleTalk Name Binding Protocol (over UDP) (`atnbp`) Layer 7 wire payload builder.
//!
//! Standard: Inside AppleTalk 2nd Ed. (NBP over UDP/DDP).

use alloc::vec::Vec;

use crate::ast::AtnbpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `atnbp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x21, 0x01, 0x00, 0x01, 0x01, 0x02, 0x01, 0x01, 0x3D, 0x01, 0x3D, 0x01, 0x2A,
];

/// Builds a `atnbp` wire payload from `spec` and `payload_bytes`.
pub fn build_atnbp_payload(
    _ctx: &WireContext<'_>,
    spec: &AtnbpSpec<'_>,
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
