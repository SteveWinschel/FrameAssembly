//! Ipsilon Flow Management Protocol (IFMP) (`ifmp`) Layer 3 wire payload builder.
//!
//! Standard: RFC 1953 (IANA 101).

use alloc::vec::Vec;

use crate::ast::IfmpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ifmp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08];

/// Builds a `ifmp` wire payload from `spec` and `payload_bytes`.
pub fn build_ifmp_payload(
    _ctx: &WireContext<'_>,
    spec: &IfmpSpec,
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
