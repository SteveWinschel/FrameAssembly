//! Daytime Protocol (`daytime`) Layer 7 wire payload builder.
//!
//! Standard: RFC 867 Daytime Protocol (TCP/UDP 13).

use alloc::vec::Vec;

use crate::ast::DaytimeSpec;
use crate::builders::WireContext;

/// Default zero-modifier `daytime` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x32, 0x31, 0x20, 0x44, 0x65, 0x63, 0x20, 0x32, 0x30, 0x32, 0x36, 0x20, 0x31, 0x32, 0x3A, 0x30,
    0x30, 0x3A, 0x30, 0x30, 0x20, 0x55, 0x54, 0x43, 0x0D, 0x0A,
];

/// Builds a `daytime` wire payload from `spec` and `payload_bytes`.
pub fn build_daytime_payload(
    _ctx: &WireContext<'_>,
    spec: &DaytimeSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if spec.isrequest.unwrap_or(false) {
        return payload_bytes.to_vec();
    }
    let bytes = match spec.timestr {
        Some(raw) => {
            crate::parser::ident::unescape_bytes(raw).unwrap_or_else(|_| raw.as_bytes().to_vec())
        }
        None => DEFAULT_BODY.to_vec(),
    };
    let mut out = Vec::with_capacity(bytes.len() + payload_bytes.len());
    out.extend_from_slice(&bytes);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
