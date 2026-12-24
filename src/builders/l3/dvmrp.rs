//! Distance Vector Multicast Routing Protocol (DVMRP) (`dvmrp`) wire builder.
//!
//! Standard: RFC 1075 / draft-ietf-idmr-dvmrp-v3.

use crate::ast::DvmrpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Builds a `dvmrp` wire payload from `spec` and `payload_bytes`.
pub fn build_dvmrp_payload(
    _ctx: &WireContext<'_>,
    spec: &DvmrpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut code = spec.code.unwrap_or(1);
    if spec.probe == Some(true) {
        code = 1;
    }
    if spec.report == Some(true) {
        code = 2;
    }
    if spec.prune == Some(true) {
        code = 7;
    }
    if spec.graft == Some(true) {
        code = 8;
    }
    if spec.graftack == Some(true) {
        code = 9;
    }
    let caps = spec.capabilities.unwrap_or(0);
    let minor = spec.minorver.unwrap_or(0xFF);
    let major = spec.majorver.unwrap_or(3);
    let genid = spec.genid.unwrap_or(1);
    let mut body = Vec::with_capacity(20 + payload_bytes.len());
    body.push(0x13);
    body.push(code);
    body.extend_from_slice(&[0, 0]);
    body.push(caps);
    body.push(minor);
    body.push(0);
    body.push(major);
    body.extend_from_slice(&genid.to_be_bytes());
    if let Some(IpAddr::V4(g)) = spec.group {
        body.extend_from_slice(&g.octets());
        if let Some(IpAddr::V4(s)) = spec.source {
            body.extend_from_slice(&s.octets());
        }
    } else if let Some(IpAddr::V4(s)) = spec.source {
        body.extend_from_slice(&[0, 0, 0, 0]);
        body.extend_from_slice(&s.octets());
    }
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
