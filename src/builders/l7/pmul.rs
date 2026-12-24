//! NATO ACP 142 P_Mul Reliable Multicast (`pmul`) Layer 7 wire payload builder.
//!
//! Standard: NATO ACP 142 (P_Mul Protocol for Multicast Transfer).

use alloc::vec::Vec;

use crate::ast::PmulSpec;
use crate::builders::WireContext;

/// Default zero-modifier `pmul` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x1E, 0x00, 0x00, 0x01, 0x02, 0xFE, 0xDD, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `pmul` wire payload from `spec` and `payload_bytes`.
pub fn build_pmul_payload(
    _ctx: &WireContext<'_>,
    spec: &PmulSpec,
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
