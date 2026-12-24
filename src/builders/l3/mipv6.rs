//! Mobile IPv6 Mobility Header (MIPv6) (`mipv6`) wire builder.
//!
//! Standard: RFC 6275 / RFC 5555 (UDP 5436).

use crate::ast::Mipv6Spec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `mipv6` wire payload from `spec` and `payload_bytes`.
pub fn build_mipv6_payload(
    _ctx: &WireContext<'_>,
    spec: &Mipv6Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let nexthdr = spec.nexthdr.unwrap_or(59);
    let mut mhtype = spec.mhtype.unwrap_or(0);
    if spec.brr == Some(true) {
        mhtype = 0;
    }
    if spec.hoti == Some(true) {
        mhtype = 1;
    }
    if spec.coti == Some(true) {
        mhtype = 2;
    }
    if spec.bu == Some(true) {
        mhtype = 5;
    }
    if spec.ba == Some(true) {
        mhtype = 6;
    }
    if spec.be == Some(true) {
        mhtype = 7;
    }
    let checksum = spec.checksum.unwrap_or(0);
    let seqno = spec.seqno.unwrap_or(1);
    let homebit = spec.homebit.unwrap_or(false);
    let lifetime = spec.lifetime.unwrap_or(60);
    let has_bu = mhtype == 5
        || mhtype == 6
        || spec.seqno.is_some()
        || spec.homebit.is_some()
        || spec.lifetime.is_some();
    let hdrlen = spec.hdrlen.unwrap_or(if has_bu { 1 } else { 0 });
    let mut body = Vec::with_capacity(16 + payload_bytes.len());
    body.push(nexthdr);
    body.push(hdrlen);
    body.push(mhtype);
    body.push(0);
    body.extend_from_slice(&checksum.to_be_bytes());
    if has_bu {
        body.extend_from_slice(&seqno.to_be_bytes());
        body.push(if homebit { 0x40 } else { 0 });
        body.push(0);
        body.extend_from_slice(&lifetime.to_be_bytes());
        body.extend_from_slice(&[0, 0, 0, 0]);
    } else {
        body.extend_from_slice(&[0, 0]);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
