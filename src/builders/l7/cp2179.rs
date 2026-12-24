//! CP2179 SCADA Protocol (`cp2179`) Layer 7 wire payload builder.
//!
//! Standard: CP2179 SCADA RTU-Master Protocol.

use alloc::vec::Vec;

use crate::ast::Cp2179Spec;
use crate::builders::WireContext;

/// Default zero-modifier `cp2179` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

/// Builds a `cp2179` wire payload from `spec` and `payload_bytes`.
pub fn build_cp2179_payload(
    _ctx: &WireContext<'_>,
    spec: &Cp2179Spec,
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
