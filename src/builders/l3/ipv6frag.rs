//! IPv6 Fragment Header (`ipv6frag`) Layer 3 wire payload builder.
//!
//! Standard: RFC 8200 §4.5.

use alloc::vec::Vec;

use crate::ast::Ipv6fragSpec;
use crate::builders::WireContext;

/// Builds a `ipv6frag` wire payload from `spec` and `payload_bytes`.
pub fn build_ipv6frag_payload(
    _ctx: &WireContext<'_>,
    spec: &Ipv6fragSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let nxthdr = spec.nxthdr.unwrap_or(59);
    let reserved = spec.reserved.unwrap_or(0);
    let offset = spec.offset.unwrap_or(0) & 0x1FFF;
    let resbits = spec.resbits.unwrap_or(0) & 0x03;
    let morefrags = spec.morefrags.unwrap_or(false);
    let fragid = spec.fragid.unwrap_or(0x1234_5678);
    let frag_word = (offset << 3) | (u16::from(resbits) << 1) | u16::from(morefrags);
    let fragdata = spec.fragdata.as_deref().unwrap_or(&[]);
    let mut body = Vec::with_capacity(8 + fragdata.len() + payload_bytes.len());
    body.push(nxthdr);
    body.push(reserved);
    body.extend_from_slice(&frag_word.to_be_bytes());
    body.extend_from_slice(&fragid.to_be_bytes());
    body.extend_from_slice(fragdata);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
