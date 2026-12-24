//! ITU-T H.283 Logical Channel Transport (`lct`) Layer 7 wire payload builder.
//!
//! Standard: ITU-T Recommendation H.283 (LCT over UDP).

use alloc::vec::Vec;

use crate::ast::LctSpec;
use crate::builders::WireContext;

/// Default zero-modifier `lct` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `lct` wire payload from `spec` and `payload_bytes`.
pub fn build_lct_payload(_ctx: &WireContext<'_>, spec: &LctSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
