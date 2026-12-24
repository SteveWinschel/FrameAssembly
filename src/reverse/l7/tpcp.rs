//! Alteon Transparent Proxy Cache Protocol (TPCP) (`tpcp`) reverse decompiler.
//!
//! Standard: Alteon WebSystems / Radware TPCP (UDP 3121).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_ip_if};

/// Attempts to dissect a `tpcp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tpcp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let tpcpver = *payload.first()?;
    let tpcptype = *payload.get(1)?;
    if !matches!(tpcpver, 1 | 2) || !matches!(tpcptype, 1..=3) {
        return None;
    }
    let flags = c_be_u16(payload, 2)?;
    let ident = c_be_u16(payload, 4)?;
    let cliport = c_be_u16(payload, 6)?;
    let c = payload.get(8..12)?;
    let s = payload.get(12..16)?;
    let cliip = Ipv4Addr::new(c[0], c[1], c[2], c[3]);
    let srvip = Ipv4Addr::new(s[0], s[1], s[2], s[3]);

    let mut tokens = String::from("tpcp");
    push_if(&mut tokens, "tpcpver", tpcpver, 1);
    push_if(&mut tokens, "tpcptype", tpcptype, 1);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "ident", ident, 0);
    push_if(&mut tokens, "cliport", cliport, 1);
    push_ip_if(&mut tokens, "cliip", cliip, Ipv4Addr::new(10, 0, 0, 1));
    push_ip_if(&mut tokens, "srvip", srvip, Ipv4Addr::new(10, 0, 0, 2));

    let body = if (tpcpver == 2 || payload.len() >= 20) && payload.len() >= 20 {
        push_if(&mut tokens, "srvport", c_be_u16(payload, 16)?, 80);
        push_if(&mut tokens, "vport", c_be_u16(payload, 18)?, 0);
        payload.get(20..)?
    } else {
        payload.get(16..)?
    };
    push_bytes_if(&mut tokens, "bodyhex", body, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Tpcp,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}
