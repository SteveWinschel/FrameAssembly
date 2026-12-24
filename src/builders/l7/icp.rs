//! Internet Cache Protocol (`icp`) wire payload builder.
//!
//! Standard: RFC 2186.

use crate::ast::IcpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// Builds a `icp` wire payload from `spec` and `payload_bytes`.
pub fn build_icp_payload(
    _ctx: &WireContext<'_>,
    spec: &IcpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut opcode = 1u8;
    if spec.query {
        opcode = 1;
    }
    if spec.hit {
        opcode = 2;
    }
    if spec.miss {
        opcode = 3;
    }
    if spec.err {
        opcode = 4;
    }
    if spec.denied {
        opcode = 22;
    }
    if let Some(op) = spec.opcode {
        opcode = op;
    }
    let version = spec.version.unwrap_or(2);
    let reqnum = spec.reqnum.unwrap_or(1);
    let options = spec.options.unwrap_or(0);
    let optdata = spec.optdata.unwrap_or(0);
    let sender = match spec.sender {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => Ipv4Addr::new(10, 0, 0, 1).octets(),
    };
    let url = spec.url.unwrap_or("test");

    let mut body = Vec::with_capacity(21 + url.len() + payload_bytes.len());
    body.extend_from_slice(&[opcode, version, 0, 0]);
    body.extend_from_slice(&reqnum.to_be_bytes());
    body.extend_from_slice(&options.to_be_bytes());
    body.extend_from_slice(&optdata.to_be_bytes());
    body.extend_from_slice(&sender);
    body.extend_from_slice(url.as_bytes());
    body.push(0);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let total = body.len().min(usize::from(u16::MAX)) as u16;
    body[2..4].copy_from_slice(&total.to_be_bytes());
    body
}
