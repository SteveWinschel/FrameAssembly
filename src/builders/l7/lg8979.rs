//! Landis & Gyr Telegyr 8979 (`lg8979`) Layer 7 wire payload builder.
//!
//! Standard: Landis & Gyr Telegyr 8979 SCADA RTU Protocol (over TCP).

use alloc::vec::Vec;

use crate::ast::Lg8979Spec;
use crate::builders::WireContext;

/// Default zero-modifier `lg8979` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0xFF, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

/// Builds a `lg8979` wire payload from `spec` and `payload_bytes`.
pub fn build_lg8979_payload(
    _ctx: &WireContext<'_>,
    spec: &Lg8979Spec,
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
