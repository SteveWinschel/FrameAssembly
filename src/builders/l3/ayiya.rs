//! AYIYA (Anything in Anything IPv6 Tunneling) (`ayiya`) wire builder.
//!
//! Standard: draft-massar-v6ops-ayiya-02 (UDP 5072).

use crate::ast::AyiyaSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// Builds a `ayiya` wire payload from `spec` and `payload_bytes`.
pub fn build_ayiya_payload(
    _ctx: &WireContext<'_>,
    spec: &AyiyaSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let idlen = spec.idlen.unwrap_or(2) & 0x0F;
    let idtype = spec.idtype.unwrap_or(1) & 0x0F;
    let siglen = spec.siglen.unwrap_or(0) & 0x0F;
    let hashtype = spec.hashtype.unwrap_or(0) & 0x0F;
    let authtype = spec.authtype.unwrap_or(0) & 0x0F;
    let mut opcode = spec.opcode.unwrap_or(1) & 0x0F;
    if spec.forward == Some(true) {
        opcode = 1;
    }
    if spec.echo == Some(true) {
        opcode = 2;
    }
    let nexthdr = spec.nexthdr.unwrap_or(59);
    let epoch = spec.epoch.unwrap_or(0);
    let identity = match spec.identity {
        Some(IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::new(10, 0, 0, 1),
    };
    let mut body = Vec::with_capacity(12 + usize::from(siglen) * 4 + payload_bytes.len());
    body.push((idlen << 4) | idtype);
    body.push((siglen << 4) | hashtype);
    body.push((authtype << 4) | opcode);
    body.push(nexthdr);
    body.extend_from_slice(&epoch.to_be_bytes());
    body.extend_from_slice(&identity.octets());
    if siglen > 0 {
        body.resize(body.len() + usize::from(siglen) * 4, 0);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
