//! Broadcom/Bosch BRP Protocol (`brp`) Layer 7 wire payload builder.
//!
//! Standard: Wireshark BRP UDP Dissector (packet-brp.c).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::BrpSpec;
use crate::builders::WireContext;

/// Default 12-byte zero BRP body trailer.
pub(crate) const DEFAULT_TRAILER: &[u8] = &[0x00; 12];

/// Extracts IPv4 octets from `ip` or falls back to `default`.
fn ipv4_octets(ip: Option<IpAddr>, default: [u8; 4]) -> [u8; 4] {
    match ip {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => default,
    }
}

/// Builds a `brp` wire payload from `spec` and `payload_bytes`.
pub fn build_brp_payload(_ctx: &WireContext<'_>, spec: &BrpSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let body_bytes = spec.body.as_deref().unwrap_or(DEFAULT_TRAILER);
    let mut out = Vec::with_capacity(12 + body_bytes.len() + payload_bytes.len());
    out.push(spec.brptype.unwrap_or(1));
    out.push(spec.trans.unwrap_or(1));
    out.push(spec.ver.unwrap_or(1));
    out.push(spec.stat.unwrap_or(0));
    out.extend_from_slice(&ipv4_octets(spec.srcip, [10, 0, 0, 1]));
    out.extend_from_slice(&ipv4_octets(spec.dstip, [10, 0, 0, 2]));
    out.extend_from_slice(body_bytes);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
