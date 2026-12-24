//! Tarantool IPROTO Binary Protocol (`tarantool`) Layer 7 wire payload builder.
//!
//! Standard: Tarantool IPROTO Spec (<https://www.tarantool.io/en/doc/latest/reference/internals/iproto/>).

use alloc::vec::Vec;

use crate::ast::TarantoolSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tarantool` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] =
    &[0xCE, 0x00, 0x00, 0x00, 0x05, 0x82, 0x00, 0x40, 0x01, 0x01];

/// Builds a `tarantool` wire payload from `spec` and `payload_bytes`.
pub fn build_tarantool_payload(
    _ctx: &WireContext<'_>,
    spec: &TarantoolSpec,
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
