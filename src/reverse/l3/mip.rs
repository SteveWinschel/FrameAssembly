//! Mobile IPv4 Registration (RFC 5944) (`mip`) reverse decompiler.
//!
//! Standard: RFC 5944.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u64, push_bool_if};
use crate::reverse::{push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `mip` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mip(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let msgtype = *payload.first()?;
    let b1 = *payload.get(1)?;
    let lifetime = c_be_u16(payload, 2)?;
    let homeaddr = Ipv4Addr::new(
        *payload.get(4)?,
        *payload.get(5)?,
        *payload.get(6)?,
        *payload.get(7)?,
    );
    let homeagent = Ipv4Addr::new(
        *payload.get(8)?,
        *payload.get(9)?,
        *payload.get(10)?,
        *payload.get(11)?,
    );
    let mut tokens = String::from("mip");
    push_if(&mut tokens, "msgtype", msgtype, 1);
    if msgtype == 3 {
        push_if(&mut tokens, "code", b1, 0);
        push_if(&mut tokens, "lifetime", lifetime, 60);
        push_ip_if(
            &mut tokens,
            "homeaddr",
            homeaddr,
            Ipv4Addr::new(10, 0, 0, 5),
        );
        push_ip_if(
            &mut tokens,
            "homeagent",
            homeagent,
            Ipv4Addr::new(10, 0, 0, 2),
        );
        let ident = c_be_u64(payload, 12)?;
        push_if(&mut tokens, "ident", ident, 1);
        return Some(ProtocolDissection {
            protocol: Protocol::Mip,
            tokens,
            residual_payload: payload.get(20..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    if payload.len() < 24 {
        return None;
    }
    push_bool_if(&mut tokens, "simult", (b1 & 0x80) != 0, false);
    push_bool_if(&mut tokens, "bcast", (b1 & 0x40) != 0, false);
    push_bool_if(&mut tokens, "decaps", (b1 & 0x20) != 0, false);
    push_bool_if(&mut tokens, "minenc", (b1 & 0x10) != 0, false);
    push_bool_if(&mut tokens, "grebit", (b1 & 0x08) != 0, false);
    push_bool_if(&mut tokens, "revtunnel", (b1 & 0x02) != 0, false);
    push_if(&mut tokens, "lifetime", lifetime, 60);
    push_ip_if(
        &mut tokens,
        "homeaddr",
        homeaddr,
        Ipv4Addr::new(10, 0, 0, 5),
    );
    push_ip_if(
        &mut tokens,
        "homeagent",
        homeagent,
        Ipv4Addr::new(10, 0, 0, 2),
    );
    let careof = Ipv4Addr::new(
        *payload.get(12)?,
        *payload.get(13)?,
        *payload.get(14)?,
        *payload.get(15)?,
    );
    push_ip_if(&mut tokens, "careof", careof, Ipv4Addr::new(10, 0, 0, 1));
    let ident = c_be_u64(payload, 16)?;
    push_if(&mut tokens, "ident", ident, 1);
    Some(ProtocolDissection {
        protocol: Protocol::Mip,
        tokens,
        residual_payload: payload.get(24..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
