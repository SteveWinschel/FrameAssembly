//! Linux IPVS Connection Sync (`ipvs`) wire payload builder.
//!
//! Standard: Linux Netfilter IPVS Sync v0/v1.

use crate::ast::IpvsSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// Returns IPv4 octets or default.
fn v4_or(ip: Option<IpAddr>, def: Ipv4Addr) -> [u8; 4] {
    match ip {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => def.octets(),
    }
}

/// Builds a `ipvs` wire payload from `spec` and `payload_bytes`.
pub fn build_ipvs_payload(
    _ctx: &WireContext<'_>,
    spec: &IpvsSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let has_entry = spec.v4entry
        || spec.clientip.is_some()
        || spec.vip.is_some()
        || spec.rip.is_some()
        || spec.vport.is_some()
        || spec.rport.is_some()
        || spec.proto.is_some()
        || spec.state.is_some();
    let nrconns = spec.nrconns.unwrap_or(u8::from(has_entry));
    let syncid = spec.syncid.unwrap_or(1);
    let version = spec.version.unwrap_or(1);

    let mut body = Vec::with_capacity(36 + payload_bytes.len());
    body.extend_from_slice(&[nrconns, syncid, 0, 0, 0, version, 0, 0]);
    if has_entry {
        let proto = spec.proto.unwrap_or(6);
        let state = spec.state.unwrap_or(1);
        let vport = spec.vport.unwrap_or(80);
        let rport = spec.rport.unwrap_or(80);
        body.extend_from_slice(&[0x00, proto]);
        body.extend_from_slice(&state.to_be_bytes());
        body.extend_from_slice(&[0x00, 0x00]);
        body.extend_from_slice(&vport.to_be_bytes());
        body.extend_from_slice(&rport.to_be_bytes());
        body.extend_from_slice(&[0u8; 6]);
        body.extend_from_slice(&v4_or(spec.clientip, Ipv4Addr::new(10, 0, 0, 10)));
        body.extend_from_slice(&v4_or(spec.vip, Ipv4Addr::new(10, 0, 0, 100)));
        body.extend_from_slice(&v4_or(spec.rip, Ipv4Addr::new(10, 0, 0, 20)));
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let size = body.len().min(usize::from(u16::MAX)) as u16;
    body[2..4].copy_from_slice(&size.to_be_bytes());
    body
}
