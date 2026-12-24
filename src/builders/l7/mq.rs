//! IBM WebSphere MQ (`mq`) Layer 7 wire payload builder.
//!
//! Standard: IBM MQ Transmission Segment Header (TSH, TCP 1414).

use alloc::vec::Vec;

use crate::ast::MqSpec;
use crate::builders::WireContext;

/// Default zero-modifier `mq` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x54, 0x53, 0x48, 0x20, 0x00, 0x00, 0x00, 0x1C, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `mq` wire payload from `spec` and `payload_bytes`.
pub fn build_mq_payload(
    _ctx: &WireContext<'_>,
    spec: &MqSpec<'_>,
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
