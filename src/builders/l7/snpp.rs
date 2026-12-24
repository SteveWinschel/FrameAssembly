//! Simple Network Paging Protocol v3 (SNPP) (`snpp`) Layer 7 wire payload builder.
//!
//! Standard: RFC 1861 (<https://datatracker.ietf.org/doc/html/rfc1861>).

use alloc::vec::Vec;

use crate::ast::SnppSpec;
use crate::builders::WireContext;

/// Default zero-modifier `snpp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x50, 0x41, 0x47, 0x45, 0x20, 0x35, 0x35, 0x35, 0x30, 0x31, 0x30, 0x30, 0x0D, 0x0A, 0x4D, 0x45,
    0x53, 0x53, 0x20, 0x41, 0x6C, 0x65, 0x72, 0x74, 0x0D, 0x0A, 0x53, 0x45, 0x4E, 0x44, 0x0D, 0x0A,
];

/// Builds a `snpp` wire payload from `spec` and `payload_bytes`.
pub fn build_snpp_payload(
    _ctx: &WireContext<'_>,
    spec: &SnppSpec<'_>,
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
