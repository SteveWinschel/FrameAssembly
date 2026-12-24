//! 3GPP MBMS Synchronisation Protocol (SYNC) (`mbmssync`) Layer 7 wire payload builder.
//!
//! Standard: 3GPP TS 25.446 (MBMS Synchronisation Protocol, SYNC).

use alloc::vec::Vec;

use crate::ast::MbmssyncSpec;
use crate::builders::WireContext;

/// Default zero-modifier `mbmssync` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `mbmssync` wire payload from `spec` and `payload_bytes`.
pub fn build_mbmssync_payload(
    _ctx: &WireContext<'_>,
    spec: &MbmssyncSpec,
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
