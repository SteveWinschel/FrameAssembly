//! ROHC over IP/IPsec (RFC 5856/5858) (`rohcinip`) Layer 3 wire payload builder.
//!
//! Standard: RFC 5856 / RFC 5858 (IANA 142).

use alloc::vec::Vec;

use crate::ast::RohcinipSpec;
use crate::builders::WireContext;

/// Default zero-modifier `rohcinip` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0xF9, 0x00, 0x00, 0x01];

/// Builds a `rohcinip` wire payload from `spec` and `payload_bytes`.
pub fn build_rohcinip_payload(
    _ctx: &WireContext<'_>,
    spec: &RohcinipSpec,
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
