//! Discard Protocol (`discard`) Layer 7 wire payload builder.
//!
//! Standard: RFC 863 Discard Protocol (TCP/UDP 9).

use alloc::vec::Vec;

use crate::ast::DiscardSpec;
use crate::builders::WireContext;

/// Default zero-modifier `discard` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x64, 0x69, 0x73, 0x63, 0x61, 0x72, 0x64, 0x20, 0x74, 0x65, 0x73, 0x74, 0x20, 0x70, 0x61, 0x79,
    0x6C, 0x6F, 0x61, 0x64,
];

/// Builds a `discard` wire payload from `spec` and `payload_bytes`.
pub fn build_discard_payload(
    _ctx: &WireContext<'_>,
    spec: &DiscardSpec<'_>,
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
