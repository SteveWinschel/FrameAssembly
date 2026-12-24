//! Port Control Protocol & NAT-PMP (PCP / NAT-PMP) (`portcontrol`) wire builder.
//!
//! Standard: RFC 6887 (PCP v2) / RFC 6886 (NAT-PMP v0).

use crate::ast::PortcontrolSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// Encodes an IPv4 or IPv6 address into PCP's 16-byte IPv6 / IPv4-mapped IPv6 format.
fn push_pcp_ip(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            out.extend_from_slice(&[0u8; 10]);
            out.extend_from_slice(&[0xFF, 0xFF]);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
    }
}

/// Builds a `portcontrol` wire payload from `spec` and `payload_bytes`.
pub fn build_portcontrol_payload(
    _ctx: &WireContext<'_>,
    spec: &PortcontrolSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ver = spec.version.unwrap_or(2);
    let resp = spec.response.unwrap_or(false);
    let mut opcode = spec.opcode.unwrap_or(0) & 0x7F;
    if spec.announce == Some(true) {
        opcode = 0;
    }
    if spec.map == Some(true) {
        opcode = 1;
    }
    if spec.peer == Some(true) {
        opcode = 2;
    }
    let rcode = spec.resultcode.unwrap_or(0);
    let lifetime = spec.lifetime.unwrap_or(0);
    let clientip = spec
        .clientip
        .unwrap_or(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    let mut body = Vec::with_capacity(60 + payload_bytes.len());
    body.push(ver);
    body.push((u8::from(resp) << 7) | opcode);
    body.push(0);
    body.push(rcode);
    body.extend_from_slice(&lifetime.to_be_bytes());
    push_pcp_ip(&mut body, clientip);
    if opcode == 1
        || opcode == 2
        || spec.nonce.is_some()
        || spec.intport.is_some()
        || spec.extport.is_some()
        || spec.extip.is_some()
    {
        if let Some(n) = spec.nonce.as_deref() {
            for i in 0..12 {
                body.push(n.get(i).copied().unwrap_or(0));
            }
        } else {
            body.extend_from_slice(&[0u8; 12]);
        }
        body.push(spec.proto.unwrap_or(6));
        body.extend_from_slice(&[0, 0, 0]);
        body.extend_from_slice(&spec.intport.unwrap_or(0).to_be_bytes());
        body.extend_from_slice(&spec.extport.unwrap_or(0).to_be_bytes());
        push_pcp_ip(
            &mut body,
            spec.extip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        );
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
