//! CORBA Zipped Inter-ORB Protocol (ZIOP) (`ziop`) Layer 7 wire payload builder.
//!
//! Standard: OMG CORBA ZIOP 1.0 Specification (formal/2011-11-04).

use alloc::vec::Vec;

use crate::ast::ZiopSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ziop` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x5A, 0x49, 0x4F, 0x50, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0C,
];

/// Builds a `ziop` wire payload from `spec` and `payload_bytes`.
pub fn build_ziop_payload(
    _ctx: &WireContext<'_>,
    spec: &ZiopSpec<'_>,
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
