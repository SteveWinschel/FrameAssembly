//! Port Control Protocol & NAT-PMP (PCP / NAT-PMP) (`portcontrol`) reverse decompiler.
//!
//! Standard: RFC 6887 (PCP v2) / RFC 6886 (NAT-PMP v0).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{push_if, push_ip_if};
use alloc::string::String;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Decodes PCP's 16-byte address slot into IPv4 (when IPv4-mapped) or IPv6.
fn read_pcp_ip(b: &[u8]) -> Option<IpAddr> {
    if b.len() < 16 {
        return None;
    }
    if b.get(..12) == Some(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]) {
        Some(IpAddr::V4(Ipv4Addr::new(
            *b.get(12)?,
            *b.get(13)?,
            *b.get(14)?,
            *b.get(15)?,
        )))
    } else {
        let mut o = [0u8; 16];
        o.copy_from_slice(b.get(..16)?);
        Some(IpAddr::V6(Ipv6Addr::from(o)))
    }
}

/// Attempts to dissect a `portcontrol` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_portcontrol(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let ver = *payload.first()?;
    let b1 = *payload.get(1)?;
    let resp = (b1 & 0x80) != 0;
    let opcode = b1 & 0x7F;
    let rcode = *payload.get(3)?;
    let lifetime = c_be_u32(payload, 4)?;
    let clientip = read_pcp_ip(payload.get(8..24)?)?;
    let mut tokens = String::from("portcontrol");
    push_if(&mut tokens, "version", ver, 2);
    push_bool_if(&mut tokens, "response", resp, false);
    push_if(&mut tokens, "opcode", opcode, 0);
    push_if(&mut tokens, "resultcode", rcode, 0);
    push_if(&mut tokens, "lifetime", lifetime, 0);
    push_ip_if(
        &mut tokens,
        "clientip",
        clientip,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
    );
    let mut consumed = 24usize;
    if payload.len() >= 60 {
        let nonce = payload.get(24..36)?;
        let proto = *payload.get(36)?;
        let intport = c_be_u16(payload, 40)?;
        let extport = c_be_u16(payload, 42)?;
        let extip = read_pcp_ip(payload.get(44..60)?)?;
        push_bytes_if(&mut tokens, "nonce", nonce, &[0u8; 12]);
        push_if(&mut tokens, "proto", proto, 6);
        push_if(&mut tokens, "intport", intport, 0);
        push_if(&mut tokens, "extport", extport, 0);
        push_ip_if(
            &mut tokens,
            "extip",
            extip,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        );
        consumed = 60;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Portcontrol,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
