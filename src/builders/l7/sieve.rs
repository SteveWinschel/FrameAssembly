//! ManageSieve Mail Filter Management (`sieve`) Layer 7 wire payload builder.
//!
//! Standard: RFC 5804 (<https://datatracker.ietf.org/doc/html/rfc5804>).

use alloc::vec::Vec;

use crate::ast::SieveSpec;
use crate::builders::WireContext;

/// Default zero-modifier `sieve` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x43, 0x41, 0x50, 0x41, 0x42, 0x49, 0x4C, 0x49, 0x54, 0x59, 0x0D, 0x0A,
];

/// Builds a `sieve` wire payload from `spec` and `payload_bytes`.
pub fn build_sieve_payload(
    _ctx: &WireContext<'_>,
    spec: &SieveSpec<'_>,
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
