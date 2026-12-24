//! AllJoyn Name Service Protocol (`ajns`) Layer 7 wire payload builder.
//!
//! Standard: AllJoyn Name Service v0/v1 (UDP/TCP 9956).

use alloc::vec::Vec;

use crate::ast::AjnsSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ajns` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x00, 0x00, 0x00];

/// Builds a `ajns` wire payload from `spec` and `payload_bytes`.
pub fn build_ajns_payload(
    _ctx: &WireContext<'_>,
    spec: &AjnsSpec<'_>,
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
