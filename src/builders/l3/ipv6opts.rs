//! IPv6 Destination Options Header (`ipv6opts`) Layer 3 wire payload builder.
//!
//! Standard: RFC 8200 §4.6.

use alloc::vec::Vec;

use crate::ast::Ipv6optsSpec;
use crate::builders::WireContext;

/// Builds a `ipv6opts` wire payload from `spec` and `payload_bytes`.
pub fn build_ipv6opts_payload(
    _ctx: &WireContext<'_>,
    spec: &Ipv6optsSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let nxthdr = spec.nxthdr.unwrap_or(59);
    let hdrextlen = spec.hdrextlen.unwrap_or(0);
    let opttype = spec.opttype.unwrap_or(1);
    let optdata = spec.optdata.as_deref().unwrap_or(&[0u8; 4]);
    let optlen = spec
        .optlen
        .unwrap_or_else(|| u8::try_from(optdata.len()).unwrap_or(u8::MAX));
    let mut body = Vec::with_capacity(8 + optdata.len() + payload_bytes.len());
    body.push(nxthdr);
    body.push(hdrextlen);
    body.push(opttype);
    body.push(optlen);
    body.extend_from_slice(optdata);
    let target = (usize::from(hdrextlen) + 1) * 8;
    if body.len() < target {
        body.resize(target, 0);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
