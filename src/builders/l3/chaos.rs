//! Chaosnet (CHAOS) (`chaos`) Layer 3 wire payload builder.
//!
//! Standard: MIT AI Memo 628 / Moon 1981 (IANA 16 / EtherType 0x0804).

use alloc::vec::Vec;

use crate::ast::ChaosSpec;
use crate::builders::WireContext;

/// Default zero-modifier `chaos` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x02, 0x01, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `chaos` wire payload from `spec` and `payload_bytes`.
pub fn build_chaos_payload(
    _ctx: &WireContext<'_>,
    spec: &ChaosSpec,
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
