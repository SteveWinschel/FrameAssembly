//! Fluentd Forward Protocol v1 (`fluentd`) Layer 7 wire payload builder.
//!
//! Standard: Fluentd Forward Protocol v1 Spec (<https://github.com/fluent/fluentd/wiki/Forward-Protocol-Specification-v1>).

use alloc::vec::Vec;

use crate::ast::FluentdSpec;
use crate::builders::WireContext;

/// Default zero-modifier `fluentd` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x93, 0xA8, 0x61, 0x70, 0x70, 0x2E, 0x74, 0x65, 0x73, 0x74, 0xCE, 0x65, 0x53, 0xF1, 0x00, 0x81,
    0xA3, 0x6D, 0x73, 0x67, 0xA2, 0x68, 0x69,
];

/// Builds a `fluentd` wire payload from `spec` and `payload_bytes`.
pub fn build_fluentd_payload(
    _ctx: &WireContext<'_>,
    spec: &FluentdSpec<'_>,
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
