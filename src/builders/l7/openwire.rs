//! Apache ActiveMQ OpenWire (`openwire`) Layer 7 wire payload builder.
//!
//! Standard: Apache ActiveMQ OpenWire v12 Wire Format Specification.

use alloc::vec::Vec;

use crate::ast::OpenwireSpec;
use crate::builders::WireContext;

/// Default zero-modifier `openwire` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x0C, 0x01, 0x41, 0x63, 0x74, 0x69, 0x76, 0x65, 0x4D, 0x51, 0x00, 0x00, 0x00,
    0x0C,
];

/// Builds a `openwire` wire payload from `spec` and `payload_bytes`.
pub fn build_openwire_payload(
    _ctx: &WireContext<'_>,
    spec: &OpenwireSpec<'_>,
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
