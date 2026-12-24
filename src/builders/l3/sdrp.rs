//! Source Demand Routing Protocol (SDRP) (`sdrp`) Layer 3 wire payload builder.
//!
//! Standard: RFC 1940 (IANA 42).

use alloc::vec::Vec;

use crate::ast::SdrpSpec;
use crate::builders::WireContext;

/// Builds a `sdrp` wire payload from `spec` and `payload_bytes`.
pub fn build_sdrp_payload(
    _ctx: &WireContext<'_>,
    spec: &SdrpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let routedata = spec.routedata.as_deref().unwrap_or(&[]);
    let mut body = Vec::with_capacity(8 + routedata.len() + payload_bytes.len());
    body.push(spec.nxthdr.unwrap_or(59));
    body.push(spec.hdrext.unwrap_or(0));
    body.push(spec.flags.unwrap_or(0));
    body.push(spec.routelen.unwrap_or(0));
    body.extend_from_slice(&[0u8; 2]);
    body.extend_from_slice(&spec.pointer.unwrap_or(8).to_be_bytes());
    body.extend_from_slice(routedata);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
