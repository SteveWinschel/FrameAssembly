//! Active Users (SYSTAT) (`systat`) Layer 7 wire payload builder.
//!
//! Standard: RFC 866 (<https://datatracker.ietf.org/doc/html/rfc866>).

use alloc::vec::Vec;

use crate::ast::SystatSpec;
use crate::builders::WireContext;

/// Default zero-modifier `systat` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x61, 0x6C, 0x69, 0x63, 0x65, 0x20, 0x20, 0x20, 0x20, 0x70, 0x74, 0x73, 0x2F, 0x30, 0x20, 0x20,
    0x20, 0x31, 0x30, 0x2E, 0x30, 0x2E, 0x30, 0x2E, 0x31, 0x0D, 0x0A,
];

/// Builds a `systat` wire payload from `spec` and `payload_bytes`.
pub fn build_systat_payload(
    _ctx: &WireContext<'_>,
    spec: &SystatSpec<'_>,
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
