//! Echo Protocol (`echoproto`) Layer 7 wire payload builder.
//!
//! Standard: RFC 862 Echo Protocol (TCP/UDP 7).

use alloc::vec::Vec;

use crate::ast::EchoprotoSpec;
use crate::builders::WireContext;

/// Default zero-modifier `echoproto` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] =
    &[0x68, 0x65, 0x6C, 0x6C, 0x6F, 0x20, 0x65, 0x63, 0x68, 0x6F];

/// Builds an `echoproto` wire payload from `spec` and `payload_bytes`.
pub fn build_echoproto_payload(
    _ctx: &WireContext<'_>,
    spec: &EchoprotoSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = if let Some(d) = spec.data.as_deref()
        && !d.is_empty()
    {
        d.to_vec()
    } else if let Some(t) = spec.text {
        crate::parser::ident::unescape_bytes(t).unwrap_or_else(|_| t.as_bytes().to_vec())
    } else {
        DEFAULT_BODY.to_vec()
    };
    let mut out = Vec::with_capacity(data.len() + payload_bytes.len());
    out.extend_from_slice(&data);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
