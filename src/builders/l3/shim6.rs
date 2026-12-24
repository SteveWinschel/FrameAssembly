//! Shim6 Level 3 Multihoming Shim Protocol (`shim6`) wire builder.
//!
//! Standard: RFC 5533.

use crate::ast::Shim6Spec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `shim6` wire payload from `spec` and `payload_bytes`.
pub fn build_shim6_payload(
    _ctx: &WireContext<'_>,
    spec: &Shim6Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let nexthdr = spec.nexthdr.unwrap_or(59);
    let hdrextlen = spec.hdrextlen.unwrap_or(1);
    let pbit = u8::from(spec.pbit.unwrap_or(true));
    let mut msgtype = spec.msgtype.unwrap_or(1) & 0x7F;
    if spec.i1 == Some(true) {
        msgtype = 1;
    }
    if spec.r1 == Some(true) {
        msgtype = 2;
    }
    if spec.i2 == Some(true) {
        msgtype = 3;
    }
    if spec.r2 == Some(true) {
        msgtype = 4;
    }
    if spec.keepalive == Some(true) {
        msgtype = 66;
    }
    let checksum = spec.checksum.unwrap_or(0);
    let ctag = spec.ctag.unwrap_or(1);
    let nonce = spec.nonce.unwrap_or(0x1234_5678);
    let mut body = Vec::with_capacity(16 + payload_bytes.len());
    body.push(nexthdr);
    body.push(hdrextlen);
    body.push((pbit << 7) | msgtype);
    body.push(0);
    body.extend_from_slice(&checksum.to_be_bytes());
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&ctag.to_be_bytes());
    body.extend_from_slice(&nonce.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
