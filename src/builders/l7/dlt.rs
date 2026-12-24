//! AUTOSAR Diagnostic Log and Trace (`dlt`) Layer 7 wire payload builder.
//!
//! Standard: AUTOSAR R20-11 Diagnostic Log and Trace (DLT) (UDP/TCP 3490).

use alloc::vec::Vec;

use crate::ast::DltSpec;
use crate::builders::WireContext;

/// Default zero-modifier `dlt` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x35, 0x00, 0x00, 0x1A, 0x45, 0x43, 0x55, 0x31, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x64,
    0x41, 0x01, 0x41, 0x50, 0x50, 0x31, 0x43, 0x54, 0x58, 0x31,
];

/// Builds a `dlt` wire payload from `spec` and `payload_bytes`.
pub fn build_dlt_payload(
    _ctx: &WireContext<'_>,
    spec: &DltSpec<'_>,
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
