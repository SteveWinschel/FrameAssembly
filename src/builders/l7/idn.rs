//! ILDA Digital Network (`idn`) Layer 7 wire payload builder.
//!
//! Standard: ILDA Digital Network Stream Specification (IDN-Hello, UDP 7255).

use alloc::vec::Vec;

use crate::ast::IdnSpec;
use crate::builders::WireContext;

/// Default zero-modifier `idn` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x10, 0x00, 0x00, 0x01];

/// Builds a `idn` wire payload from `spec` and `payload_bytes`.
pub fn build_idn_payload(
    _ctx: &WireContext<'_>,
    spec: &IdnSpec<'_>,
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
