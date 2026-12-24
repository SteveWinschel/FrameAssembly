//! Aggregate Server Access Protocol (RSerPool ASAP) (`asap`) wire builder.
//!
//! Standard: RFC 5352.

use crate::ast::AsapSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Builds a `asap` wire payload from `spec` and `payload_bytes`.
pub fn build_asap_payload(
    _ctx: &WireContext<'_>,
    spec: &AsapSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut msgtype = spec.msgtype.unwrap_or(1);
    if spec.reg == Some(true) {
        msgtype = 1;
    }
    if spec.dereg == Some(true) {
        msgtype = 2;
    }
    if spec.regresp == Some(true) {
        msgtype = 3;
    }
    if spec.hres == Some(true) {
        msgtype = 5;
    }
    if spec.keepalive == Some(true) {
        msgtype = 7;
    }
    let flags = spec.flags.unwrap_or(0);
    let mut body = Vec::with_capacity(48 + payload_bytes.len());
    body.push(msgtype);
    body.push(flags);
    body.extend_from_slice(&[0, 0]);
    if let Some(ph) = spec.poolhandle {
        let pb = ph.as_bytes();
        let tlen = 4 + pb.len();
        body.extend_from_slice(&0x000Du16.to_be_bytes());
        body.extend_from_slice(&(tlen as u16).to_be_bytes());
        body.extend_from_slice(pb);
        while body.len() % 4 != 0 {
            body.push(0);
        }
    }
    if let Some(peid) = spec.peid {
        body.extend_from_slice(&0x000Au16.to_be_bytes());
        body.extend_from_slice(&8u16.to_be_bytes());
        body.extend_from_slice(&peid.to_be_bytes());
    }
    if let Some(IpAddr::V4(v4)) = spec.peip {
        body.extend_from_slice(&0x0001u16.to_be_bytes());
        body.extend_from_slice(&8u16.to_be_bytes());
        body.extend_from_slice(&v4.octets());
    }
    if let Some(port) = spec.peport {
        body.extend_from_slice(&0x0003u16.to_be_bytes());
        body.extend_from_slice(&8u16.to_be_bytes());
        body.extend_from_slice(&port.to_be_bytes());
        body.extend_from_slice(&[0, 0]);
    }
    let length = spec.length.unwrap_or(body.len() as u16);
    body[2..4].copy_from_slice(&length.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
