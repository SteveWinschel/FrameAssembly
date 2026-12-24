//! ScyllaDB Internal Seastar RPC (`scylla`) Layer 7 wire payload builder.
//!
//! Standard: ScyllaDB Seastar RPC Wire Format (Wireshark packet-scylla.c).

use alloc::vec::Vec;

use crate::ast::ScyllaSpec;
use crate::builders::WireContext;

/// Default zero-modifier `scylla` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `scylla` wire payload from `spec` and `payload_bytes`.
pub fn build_scylla_payload(
    _ctx: &WireContext<'_>,
    spec: &ScyllaSpec,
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
