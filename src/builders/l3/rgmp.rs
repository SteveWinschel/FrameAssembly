//! Router-port Group Management Protocol (RGMP) (`rgmp`) wire builder.
//!
//! Standard: RFC 3488.

use crate::ast::RgmpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Builds a `rgmp` wire payload from `spec` and `payload_bytes`.
pub fn build_rgmp_payload(
    _ctx: &WireContext<'_>,
    spec: &RgmpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut msgtype = spec.msgtype.unwrap_or(0xFF);
    if spec.hello == Some(true) {
        msgtype = 0xFF;
    }
    if spec.bye == Some(true) {
        msgtype = 0xFE;
    }
    if spec.join == Some(true) {
        msgtype = 0xFD;
    }
    if spec.leave == Some(true) {
        msgtype = 0xFC;
    }
    let code = spec.code.unwrap_or(0);
    let group = match spec.group {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => [0, 0, 0, 0],
    };
    let _ = spec.mcastdst;
    let _ = spec.ttlone;
    let mut body = Vec::with_capacity(8 + payload_bytes.len());
    body.push(msgtype);
    body.push(code);
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&group);
    let mut all = Vec::with_capacity(body.len() + payload_bytes.len());
    all.extend_from_slice(&body);
    all.extend_from_slice(payload_bytes);
    let csum = spec
        .checksum
        .unwrap_or_else(|| crate::builders::carriers::internet_checksum(&all));
    body[2..4].copy_from_slice(&csum.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
