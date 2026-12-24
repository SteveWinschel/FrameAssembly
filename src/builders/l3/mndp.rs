//! MikroTik Neighbor Discovery Protocol (MNDP) (`mndp`) wire builder.
//!
//! Standard: MikroTik MNDP Specification (UDP 5678).

use crate::ast::MndpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Builds a `mndp` wire payload from `spec` and `payload_bytes`.
pub fn build_mndp_payload(
    _ctx: &WireContext<'_>,
    spec: &MndpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ttlval = spec.ttlval.unwrap_or(0);
    let seqno = spec.seqno.unwrap_or(1);
    let mac = spec.macaddr.unwrap_or([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let mut body = Vec::with_capacity(64 + payload_bytes.len());
    body.extend_from_slice(&ttlval.to_be_bytes());
    body.extend_from_slice(&seqno.to_be_bytes());
    body.extend_from_slice(&1u16.to_be_bytes());
    body.extend_from_slice(&6u16.to_be_bytes());
    body.extend_from_slice(&mac);
    if let Some(s) = spec.identity {
        body.extend_from_slice(&5u16.to_be_bytes());
        body.extend_from_slice(&(s.len() as u16).to_be_bytes());
        body.extend_from_slice(s.as_bytes());
    }
    if let Some(s) = spec.versionstr {
        body.extend_from_slice(&7u16.to_be_bytes());
        body.extend_from_slice(&(s.len() as u16).to_be_bytes());
        body.extend_from_slice(s.as_bytes());
    }
    if let Some(s) = spec.platform {
        body.extend_from_slice(&8u16.to_be_bytes());
        body.extend_from_slice(&(s.len() as u16).to_be_bytes());
        body.extend_from_slice(s.as_bytes());
    }
    if let Some(up) = spec.uptime {
        body.extend_from_slice(&10u16.to_be_bytes());
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&up.to_le_bytes());
    }
    if let Some(s) = spec.softid {
        body.extend_from_slice(&11u16.to_be_bytes());
        body.extend_from_slice(&(s.len() as u16).to_be_bytes());
        body.extend_from_slice(s.as_bytes());
    }
    if let Some(s) = spec.board {
        body.extend_from_slice(&12u16.to_be_bytes());
        body.extend_from_slice(&(s.len() as u16).to_be_bytes());
        body.extend_from_slice(s.as_bytes());
    }
    if let Some(IpAddr::V6(v6)) = spec.ipv6addr {
        body.extend_from_slice(&15u16.to_be_bytes());
        body.extend_from_slice(&16u16.to_be_bytes());
        body.extend_from_slice(&v6.octets());
    }
    if let Some(s) = spec.iface {
        body.extend_from_slice(&16u16.to_be_bytes());
        body.extend_from_slice(&(s.len() as u16).to_be_bytes());
        body.extend_from_slice(s.as_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
