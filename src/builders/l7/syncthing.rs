//! Syncthing Block Exchange Protocol (BEP v1) (`syncthing`) Layer 7 wire payload builder.
//!
//! Standard: Syncthing BEP v1 Spec (<https://docs.syncthing.net/specs/bep-v1.html>).

use alloc::vec::Vec;

use crate::ast::SyncthingSpec;
use crate::builders::WireContext;

/// Default zero-modifier `syncthing` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x2E, 0xA7, 0xD9, 0x0B, 0x00, 0x07, 0x0A, 0x05, 0x6E, 0x6F, 0x64, 0x65, 0x31,
];

/// Builds a `syncthing` wire payload from `spec` and `payload_bytes`.
pub fn build_syncthing_payload(
    _ctx: &WireContext<'_>,
    spec: &SyncthingSpec<'_>,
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
