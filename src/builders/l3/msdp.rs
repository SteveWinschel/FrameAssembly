//! Multicast Source Discovery Protocol (MSDP) (`msdp`) wire builder.
//!
//! Standard: RFC 3618.

use crate::ast::MsdpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// Builds a `msdp` wire payload from `spec` and `payload_bytes`.
pub fn build_msdp_payload(
    _ctx: &WireContext<'_>,
    spec: &MsdpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut msgtype = spec.msgtype.unwrap_or(4);
    if spec.sa == Some(true) {
        msgtype = 1;
    }
    if spec.sareq == Some(true) {
        msgtype = 2;
    }
    if spec.saresp == Some(true) {
        msgtype = 3;
    }
    if spec.keepalive == Some(true) {
        msgtype = 4;
    }
    if spec.notify == Some(true) {
        msgtype = 5;
    }
    let mut body = Vec::with_capacity(24 + payload_bytes.len());
    body.push(msgtype);
    body.extend_from_slice(&[0, 0]);
    if msgtype == 1 || msgtype == 3 {
        let count = spec.entrycount.unwrap_or(1);
        let rp = match spec.rpaddr {
            Some(IpAddr::V4(v4)) => v4,
            _ => Ipv4Addr::new(10, 0, 0, 1),
        };
        let plen = spec.prefixlen.unwrap_or(32);
        let grp = match spec.groupaddr {
            Some(IpAddr::V4(v4)) => v4,
            _ => Ipv4Addr::new(239, 0, 0, 1),
        };
        let src = match spec.sourceaddr {
            Some(IpAddr::V4(v4)) => v4,
            _ => Ipv4Addr::new(10, 0, 0, 10),
        };
        body.push(count);
        body.extend_from_slice(&rp.octets());
        body.extend_from_slice(&[0, 0, 0, plen]);
        body.extend_from_slice(&grp.octets());
        body.extend_from_slice(&src.octets());
    } else if msgtype == 5 {
        body.push(spec.errcode.unwrap_or(0));
        body.push(spec.errsubcode.unwrap_or(0));
    }
    let len = body.len() as u16;
    body[1..3].copy_from_slice(&len.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
