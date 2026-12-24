//! ITU-T H.245 Multimedia Control (`h245`) Layer 7 wire payload builder.
//!
//! Standard: ITU-T Recommendation H.245 (Control Protocol for Multimedia Communication).

use alloc::vec::Vec;

use crate::ast::H245Spec;
use crate::builders::WireContext;

/// Default zero-modifier `h245` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x03, 0x00, 0x00, 0x06, 0x21, 0x00];

/// Builds a `h245` wire payload from `spec` and `payload_bytes`.
pub fn build_h245_payload(
    _ctx: &WireContext<'_>,
    spec: &H245Spec,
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
