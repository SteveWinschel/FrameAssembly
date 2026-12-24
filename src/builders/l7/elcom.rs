//! ELCOM-90 Communication Protocol (`elcom`) wire payload builder.
//!
//! Standard: SINTEF ELCOM-90 (IEC 60870-6 predecessor).

use alloc::vec::Vec;

use crate::ast::ElcomSpec;
use crate::builders::WireContext;

/// Builds a `elcom` wire payload from `spec` and `payload_bytes`.
pub fn build_elcom_payload(
    _ctx: &WireContext<'_>,
    spec: &ElcomSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let pdutype = spec.pdutype.unwrap_or(0x20);
    let response = spec.response.unwrap_or(false);
    let reason = spec.reason.unwrap_or(0);
    let result = spec.result.unwrap_or(0);
    let version = spec.version.unwrap_or(1);
    let grouptype = spec.grouptype.unwrap_or(1);
    let groupnum = spec.groupnum.unwrap_or(1);
    let groupprio = spec.groupprio.unwrap_or(0);
    let groupsize = spec.groupsize.unwrap_or(1);
    let groupidx1 = spec.groupidx1.unwrap_or(1);
    let groupidx2 = spec.groupidx2.unwrap_or(1);
    let oid = spec.oid.unwrap_or("");

    let extended = reason != 0
        || result != 0
        || version != 1
        || grouptype != 1
        || groupnum != 1
        || groupprio != 0
        || groupsize != 1
        || groupidx1 != 1
        || groupidx2 != 1
        || !oid.is_empty();

    let mut body = Vec::with_capacity(20 + oid.len() + payload_bytes.len());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.push(pdutype);
    body.push(u8::from(response));

    if extended {
        let oid_bytes = oid.as_bytes();
        let oid_len = u8::try_from(oid_bytes.len()).unwrap_or(u8::MAX);
        body.push(version);
        body.push(result);
        body.push(reason);
        body.push(grouptype);
        body.push(groupnum);
        body.push(groupprio);
        body.push(groupsize);
        body.extend_from_slice(&groupidx1.to_be_bytes());
        body.extend_from_slice(&groupidx2.to_be_bytes());
        body.push(oid_len);
        body.extend_from_slice(&oid_bytes[..usize::from(oid_len)]);
    }

    let elcom_len = u16::try_from(body.len().saturating_sub(2)).unwrap_or(u16::MAX);
    body[0..2].copy_from_slice(&elcom_len.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
