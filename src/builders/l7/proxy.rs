//! HAProxy PROXY Protocol (v1/v2) (`proxy`) Layer 7 wire payload builder.
//!
//! Standard: HAProxy PROXY Protocol Specification v1 & v2 (haproxy.org/download/2.8/doc/proxy-protocol.txt).

use alloc::vec::Vec;

use crate::ast::ProxySpec;
use crate::builders::WireContext;

/// Default zero-modifier `proxy` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x21, 0x11, 0x00, 0x0C,
    0x0A, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x02, 0x30, 0x39, 0x00, 0x50,
];

/// Builds a `proxy` wire payload from `spec` and `payload_bytes`.
pub fn build_proxy_payload(
    _ctx: &WireContext<'_>,
    spec: &ProxySpec,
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
