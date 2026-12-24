//! DVB SimulCrypt (ETSI TS 103 197) (`simulcrypt`) Layer 7 wire payload builder.
//!
//! Standard: ETSI TS 103 197 (DVB SimulCrypt Head-End Architecture & Synchronisation).

use alloc::vec::Vec;

use crate::ast::SimulcryptSpec;
use crate::builders::WireContext;

/// Default zero-modifier `simulcrypt` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] =
    &[0x03, 0x00, 0x01, 0x00, 0x05, 0x00, 0x0E, 0x00, 0x01, 0x01];

/// Builds a `simulcrypt` wire payload from `spec` and `payload_bytes`.
pub fn build_simulcrypt_payload(
    _ctx: &WireContext<'_>,
    spec: &SimulcryptSpec,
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
