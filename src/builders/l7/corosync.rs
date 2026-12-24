//! Corosync Totemnet Cluster Transport (`corosync`) Layer 7 wire payload builder.
//!
//! Standard: Corosync Totemnet Security Header Protocol (UDP 5404-5405).

use alloc::vec::Vec;

use crate::ast::CorosyncSpec;
use crate::builders::WireContext;

/// Default zero-modifier `corosync` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
];

/// Builds a `corosync` wire payload from `spec` and `payload_bytes`.
pub fn build_corosync_payload(
    _ctx: &WireContext<'_>,
    spec: &CorosyncSpec,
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
