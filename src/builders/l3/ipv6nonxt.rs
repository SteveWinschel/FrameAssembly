//! IPv6 No Next Header (`ipv6nonxt`) Layer 3 wire payload builder.
//!
//! Standard: RFC 8200 §4.7.

use alloc::vec::Vec;

use crate::ast::Ipv6nonxtSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ipv6nonxt` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[];

/// Builds a `ipv6nonxt` wire payload from `spec` and `payload_bytes`.
pub fn build_ipv6nonxt_payload(
    _ctx: &WireContext<'_>,
    spec: &Ipv6nonxtSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref().unwrap_or(DEFAULT_BODY);
    let mut body = Vec::with_capacity(data.len() + payload_bytes.len());
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
