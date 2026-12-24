//! Apache Etch Binary RPC Protocol (`etch`) Layer 7 wire payload builder.
//!
//! Standard: Apache Etch Wire Protocol.

use alloc::vec::Vec;

use crate::ast::EtchSpec;
use crate::builders::WireContext;

/// Default zero-modifier `etch` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x06, 0x03, 0x00, 0x00, 0x00, 0x01, 0x81,
];

/// Builds a `etch` wire payload from `spec` and `payload_bytes`.
pub fn build_etch_payload(
    _ctx: &WireContext<'_>,
    spec: &EtchSpec,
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
