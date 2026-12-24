//! Open Sound Control (OSC 1.0/1.1) (`osc`) Layer 7 wire payload builder.
//!
//! Standard: Open Sound Control 1.0/1.1 Specification (opensoundcontrol.stanford.edu).

use alloc::vec::Vec;

use crate::ast::OscSpec;
use crate::builders::WireContext;

/// Default zero-modifier `osc` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x0C, 0x2F, 0x70, 0x69, 0x6E, 0x67, 0x00, 0x00, 0x00, 0x2C, 0x00, 0x00, 0x00,
];

/// Builds a `osc` wire payload from `spec` and `payload_bytes`.
pub fn build_osc_payload(
    _ctx: &WireContext<'_>,
    spec: &OscSpec<'_>,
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
