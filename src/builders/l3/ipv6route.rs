//! IPv6 Routing Header (Non-SRv6 Types 0/2/3) (`ipv6route`) Layer 3 wire payload builder.
//!
//! Standard: RFC 8200 §4.4 / RFC 6275 / RFC 6554.

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv6Addr};

use crate::ast::Ipv6routeSpec;
use crate::builders::WireContext;

/// Builds a `ipv6route` wire payload from `spec` and `payload_bytes`.
pub fn build_ipv6route_payload(
    _ctx: &WireContext<'_>,
    spec: &Ipv6routeSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let nxthdr = spec.nxthdr.unwrap_or(59);
    let hdrextlen = spec.hdrextlen.unwrap_or(2);
    let rtype = spec.rtype.unwrap_or(0);
    let segleft = spec.segleft.unwrap_or(1);
    let reserved = spec.reserved.unwrap_or(0);
    let addr = match spec.addr {
        Some(IpAddr::V6(v6)) => v6,
        _ => Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 3),
    };
    let mut body = Vec::with_capacity(24 + payload_bytes.len());
    body.push(nxthdr);
    body.push(hdrextlen);
    body.push(rtype);
    body.push(segleft);
    body.extend_from_slice(&reserved.to_be_bytes());
    body.extend_from_slice(&addr.octets());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
