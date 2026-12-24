//! Character Generator Protocol (`chargen`) Layer 7 wire payload builder.
//!
//! Standard: RFC 864 Character Generator Protocol (TCP/UDP 19).

use alloc::vec::Vec;

use crate::ast::ChargenSpec;
use crate::builders::WireContext;

/// Default zero-modifier `chargen` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30,
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x0D, 0x0A,
];

/// Builds a `chargen` wire payload from `spec` and `payload_bytes`.
pub fn build_chargen_payload(
    _ctx: &WireContext<'_>,
    spec: &ChargenSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = match spec.data {
        Some(raw) => {
            crate::parser::ident::unescape_bytes(raw).unwrap_or_else(|_| raw.as_bytes().to_vec())
        }
        None => DEFAULT_BODY.to_vec(),
    };
    let mut out = Vec::with_capacity(data.len() + payload_bytes.len());
    out.extend_from_slice(&data);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
