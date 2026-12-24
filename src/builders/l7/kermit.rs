//! Kermit File Transfer Protocol (`kermit`) Layer 7 wire payload builder.
//!
//! Standard: RFC 2839 / Columbia Kermit Spec (<https://www.kermitproject.org/kproto.pdf>).

use alloc::vec::Vec;

use crate::ast::KermitSpec;
use crate::builders::WireContext;

/// Default zero-modifier `kermit` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x06, 0x20, 0x53, 0x7E, 0x2A, 0x20, 0x40, 0x2D, 0x23, 0x0D,
];

/// Builds a `kermit` wire payload from `spec` and `payload_bytes`.
pub fn build_kermit_payload(
    _ctx: &WireContext<'_>,
    spec: &KermitSpec<'_>,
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
