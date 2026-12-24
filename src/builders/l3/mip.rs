//! Mobile IPv4 Registration (RFC 5944) (`mip`) wire builder.
//!
//! Standard: RFC 5944.

use crate::ast::MipSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// Builds a `mip` wire payload from `spec` and `payload_bytes`.
pub fn build_mip_payload(_ctx: &WireContext<'_>, spec: &MipSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let mut msgtype = spec.msgtype.unwrap_or(1);
    if spec.regreq == Some(true) {
        msgtype = 1;
    }
    if spec.regrep == Some(true) {
        msgtype = 3;
    }
    let flags = (u8::from(spec.simult.unwrap_or(false)) << 7)
        | (u8::from(spec.bcast.unwrap_or(false)) << 6)
        | (u8::from(spec.decaps.unwrap_or(false)) << 5)
        | (u8::from(spec.minenc.unwrap_or(false)) << 4)
        | (u8::from(spec.grebit.unwrap_or(false)) << 3)
        | (u8::from(spec.revtunnel.unwrap_or(false)) << 1);
    let code = spec.code.unwrap_or(0);
    let lifetime = spec.lifetime.unwrap_or(60);
    let homeaddr = match spec.homeaddr {
        Some(IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::new(10, 0, 0, 5),
    };
    let homeagent = match spec.homeagent {
        Some(IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::new(10, 0, 0, 2),
    };
    let careof = match spec.careof {
        Some(IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::new(10, 0, 0, 1),
    };
    let ident = spec.ident.unwrap_or(1);
    let mut body = Vec::with_capacity(24 + payload_bytes.len());
    body.push(msgtype);
    body.push(if msgtype == 3 { code } else { flags });
    body.extend_from_slice(&lifetime.to_be_bytes());
    body.extend_from_slice(&homeaddr.octets());
    body.extend_from_slice(&homeagent.octets());
    if msgtype != 3 {
        body.extend_from_slice(&careof.octets());
    }
    body.extend_from_slice(&ident.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
