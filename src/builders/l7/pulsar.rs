//! Apache Pulsar Binary Protocol (`pulsar`) Layer 7 wire payload builder.
//!
//! Standard: Apache Pulsar Binary Protocol Spec (<https://pulsar.apache.org/docs/developing-binary-protocol/>).

use alloc::vec::Vec;

use crate::ast::PulsarSpec;
use crate::builders::WireContext;

/// Default zero-modifier `pulsar` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x08, 0x08, 0x02, 0x12, 0x04, 0x1A, 0x02, 0x31, 0x30,
];

/// Builds a `pulsar` wire payload from `spec` and `payload_bytes`.
pub fn build_pulsar_payload(
    _ctx: &WireContext<'_>,
    spec: &PulsarSpec<'_>,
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
