//! Apache Ignite Thin Client Protocol (`ignite`) Layer 7 wire payload builder.
//!
//! Standard: Apache Ignite Binary Client Protocol (<https://ignite.apache.org/docs/latest/thin-clients/binary-client-protocol>).

use alloc::vec::Vec;

use crate::ast::IgniteSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ignite` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x08, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x07, 0x00, 0x00, 0x00, 0x02,
];

/// Builds a `ignite` wire payload from `spec` and `payload_bytes`.
pub fn build_ignite_payload(
    _ctx: &WireContext<'_>,
    spec: &IgniteSpec<'_>,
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
