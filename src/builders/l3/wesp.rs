//! Wrapped Encapsulating Security Payload (WESP) (`wesp`) Layer 3 wire payload builder.
//!
//! Standard: RFC 5840 (IANA 141).

use alloc::vec::Vec;

use crate::ast::WespSpec;
use crate::builders::WireContext;

/// Builds a `wesp` wire payload from `spec` and `payload_bytes`.
pub fn build_wesp_payload(
    _ctx: &WireContext<'_>,
    spec: &WespSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(12 + payload_bytes.len());
    body.push(spec.nxthdr.unwrap_or(50));
    body.push(spec.hdrlen.unwrap_or(12));
    body.push(spec.wespflags.unwrap_or(0));
    body.push(spec.reserved.unwrap_or(0));
    body.extend_from_slice(&spec.spi.unwrap_or(256).to_be_bytes());
    body.extend_from_slice(&spec.seqnum.unwrap_or(1).to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
