//! Identifier-Locator Network Protocol (IPv6 Nonce) (`ilnp`) Layer 3 wire payload builder.
//!
//! Standard: RFC 6744 (IPv6 Destination Options Nonce type 0x8B).

use alloc::vec::Vec;

use crate::ast::IlnpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ilnp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x3B, 0x00, 0x8B, 0x04, 0x11, 0x22, 0x33, 0x44];

/// Builds a `ilnp` wire payload from `spec` and `payload_bytes`.
pub fn build_ilnp_payload(
    _ctx: &WireContext<'_>,
    spec: &IlnpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(nonce) = spec.nonce.as_deref() {
        let n = nonce.len().min(4);
        body[4..4 + n].copy_from_slice(&nonce[..n]);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
