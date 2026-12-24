//! 3GPP2 A11 Signaling (`a11`) wire payload builder.
//!
//! Standard: 3GPP2 A.S0009 / RFC 3344.

use crate::ast::A11Spec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// Extracts an IPv4 address or falls back to `default`.
fn v4_or(ip: Option<IpAddr>, default: Ipv4Addr) -> [u8; 4] {
    match ip {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => default.octets(),
    }
}

/// Builds a `a11` wire payload from `spec` and `payload_bytes`.
pub fn build_a11_payload(_ctx: &WireContext<'_>, spec: &A11Spec, payload_bytes: &[u8]) -> Vec<u8> {
    let mut msgtype = 1u8;
    if spec.regreq {
        msgtype = 1;
    }
    if spec.regrep {
        msgtype = 3;
    }
    if spec.regupd {
        msgtype = 20;
    }
    if spec.regack {
        msgtype = 22;
    }
    if spec.sessupd {
        msgtype = 24;
    }
    if spec.sessack {
        msgtype = 26;
    }
    let b1 = if matches!(msgtype, 3 | 22 | 26) {
        spec.code.unwrap_or(0)
    } else {
        spec.flags.unwrap_or(0)
    };
    let lifetime = spec.lifetime.unwrap_or(600);
    let ident = spec.ident.unwrap_or(1);

    let mut body = Vec::with_capacity(24 + payload_bytes.len());
    body.push(msgtype);
    body.push(b1);
    body.extend_from_slice(&lifetime.to_be_bytes());
    body.extend_from_slice(&v4_or(spec.homeaddr, Ipv4Addr::new(10, 0, 0, 1)));
    body.extend_from_slice(&v4_or(spec.homeagent, Ipv4Addr::new(10, 0, 0, 2)));
    body.extend_from_slice(&v4_or(spec.coa, Ipv4Addr::new(10, 0, 0, 1)));
    body.extend_from_slice(&ident.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
