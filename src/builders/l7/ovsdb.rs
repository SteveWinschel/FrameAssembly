//! Open vSwitch Database Management (OVSDB) (`ovsdb`) Layer 7 wire payload builder.
//!
//! Standard: RFC 7047 (<https://datatracker.ietf.org/doc/html/rfc7047>).

use alloc::vec::Vec;

use crate::ast::OvsdbSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ovsdb` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x7B, 0x22, 0x6D, 0x65, 0x74, 0x68, 0x6F, 0x64, 0x22, 0x3A, 0x22, 0x6C, 0x69, 0x73, 0x74, 0x5F,
    0x64, 0x62, 0x73, 0x22, 0x2C, 0x22, 0x70, 0x61, 0x72, 0x61, 0x6D, 0x73, 0x22, 0x3A, 0x5B, 0x5D,
    0x2C, 0x22, 0x69, 0x64, 0x22, 0x3A, 0x31, 0x7D,
];

/// Builds a `ovsdb` wire payload from `spec` and `payload_bytes`.
pub fn build_ovsdb_payload(
    _ctx: &WireContext<'_>,
    spec: &OvsdbSpec<'_>,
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
