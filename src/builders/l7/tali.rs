//! Transport Adapter Layer Interface (RFC 3094) (`tali`) Layer 7 wire payload builder.
//!
//! Standard: RFC 3094 (Tekelec's Transport Adapter Layer Interface).

use alloc::vec::Vec;

use crate::ast::TaliSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tali` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] =
    &[0x54, 0x41, 0x4C, 0x49, 0x74, 0x65, 0x73, 0x74, 0x00, 0x00];

/// Builds a `tali` wire payload from `spec` and `payload_bytes`.
pub fn build_tali_payload(
    _ctx: &WireContext<'_>,
    spec: &TaliSpec<'_>,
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
