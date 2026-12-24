//! IPv6 Routing Header (Non-SRv6 Types 0/2/3) (`ipv6route`) reverse decompiler.
//!
//! Standard: RFC 8200 §4.4 / RFC 6275 / RFC 6554.

use alloc::string::String;
use core::net::Ipv6Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if, push_ip_if};

/// Attempts to dissect an `ipv6route` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ipv6route(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let rtype = *payload.get(2)?;
    if rtype == 4 {
        return None;
    }
    let nxthdr = *payload.first()?;
    let hdrextlen = *payload.get(1)?;
    let segleft = *payload.get(3)?;
    let reserved = c_be_u32(payload, 4)?;
    let addr_b: [u8; 16] = payload.get(8..24)?.try_into().ok()?;
    let addr = Ipv6Addr::from(addr_b);
    let def_addr = Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 3);
    let mut tokens = String::from("ipv6route");
    push_if(&mut tokens, "nxthdr", nxthdr, 59);
    push_if(&mut tokens, "hdrextlen", hdrextlen, 2);
    push_if(&mut tokens, "rtype", rtype, 0);
    push_if(&mut tokens, "segleft", segleft, 1);
    push_if(&mut tokens, "reserved", reserved, 0);
    push_ip_if(&mut tokens, "addr", addr, def_addr);
    Some(ProtocolDissection {
        protocol: Protocol::Ipv6route,
        tokens,
        residual_payload: payload.get(24..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
