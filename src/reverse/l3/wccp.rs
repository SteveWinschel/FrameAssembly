//! Cisco Web Cache Communication Protocol v2 (WCCP) (`wccp`) reverse decompiler.
//!
//! Standard: draft-wilson-wrec-wccp-v2-01 (UDP 2048).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{push_hex, push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `wccp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wccp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 108 {
        return None;
    }
    let msgtype = c_be_u32(payload, 0)?;
    let ver = c_be_u16(payload, 4)?;
    let secopt = c_be_u32(payload, 12)?;
    let svctype = *payload.get(20)?;
    let svcid = *payload.get(21)?;
    let prio = *payload.get(22)?;
    let svcproto = *payload.get(23)?;
    let svcflags = c_be_u32(payload, 24)?;
    let wcip = Ipv4Addr::new(
        *payload.get(48)?,
        *payload.get(49)?,
        *payload.get(50)?,
        *payload.get(51)?,
    );
    let hashrev = c_be_u16(payload, 52)?;
    let weight = c_be_u16(payload, 54)?;
    let changenum = c_be_u32(payload, 96)?;
    let mut tokens = String::from("wccp");
    push_if(&mut tokens, "msgtype", msgtype, 10);
    push_hex(&mut tokens, "version", u64::from(ver), 0x0200, 4);
    push_if(&mut tokens, "secopt", secopt, 0);
    push_if(&mut tokens, "svctype", svctype, 0);
    push_if(&mut tokens, "svcid", svcid, 0);
    push_if(&mut tokens, "priority", prio, 0);
    push_if(&mut tokens, "svcproto", svcproto, 0);
    push_hex(&mut tokens, "svcflags", u64::from(svcflags), 0, 8);
    push_ip_if(&mut tokens, "wcip", wcip, Ipv4Addr::new(10, 0, 0, 1));
    push_if(&mut tokens, "hashrev", hashrev, 0);
    push_if(&mut tokens, "weight", weight, 0);
    push_if(&mut tokens, "changenum", changenum, 1);
    Some(ProtocolDissection {
        protocol: Protocol::Wccp,
        tokens,
        residual_payload: payload.get(108..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
