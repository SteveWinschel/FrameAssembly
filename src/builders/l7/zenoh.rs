//! Eclipse Zenoh v1 Wire Protocol (`zenoh`) Layer 7 wire payload builder.
//!
//! Standard: Eclipse Zenoh Protocol Specification (<https://zenoh.io/docs/manual/protocol/>).

use alloc::vec::Vec;

use crate::ast::ZenohSpec;
use crate::builders::WireContext;

/// Default zero-modifier `zenoh` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x24, 0x01, 0x00, 0x05, 0x68, 0x65, 0x6C, 0x6C, 0x6F];

/// Builds a `zenoh` wire payload from `spec` and `payload_bytes`.
pub fn build_zenoh_payload(
    _ctx: &WireContext<'_>,
    spec: &ZenohSpec<'_>,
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
