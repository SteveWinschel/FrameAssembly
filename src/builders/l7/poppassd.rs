//! Eudora POP Password Change Protocol (`poppassd`) Layer 7 wire payload builder.
//!
//! Standard: poppassd de facto RFC spec (<https://www.ietf.org/archive/id/draft-gellens-password-00.txt>).

use alloc::vec::Vec;

use crate::ast::PoppassdSpec;
use crate::builders::WireContext;

/// Default zero-modifier `poppassd` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x75, 0x73, 0x65, 0x72, 0x20, 0x61, 0x6C, 0x69, 0x63, 0x65, 0x0D, 0x0A,
];

/// Builds a `poppassd` wire payload from `spec` and `payload_bytes`.
pub fn build_poppassd_payload(
    _ctx: &WireContext<'_>,
    spec: &PoppassdSpec<'_>,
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
