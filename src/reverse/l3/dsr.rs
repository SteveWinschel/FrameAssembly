//! Dynamic Source Routing (DSR) (`dsr`) reverse decompiler.
//!
//! Standard: RFC 4728.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::{push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `dsr` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dsr(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let nexthdr = *payload.first()?;
    let flowstate = (*payload.get(1)? & 0x80) != 0;
    let paylen = c_be_u16(payload, 2)?;
    let opttype = *payload.get(4)?;
    let mut tokens = String::from("dsr");
    push_if(&mut tokens, "nexthdr", nexthdr, 59);
    push_bool_if(&mut tokens, "flowstate", flowstate, false);
    push_if(&mut tokens, "opttype", opttype, 1);
    if opttype == 2 {
        let reqid = c_be_u16(payload, 6)?;
        let tip = Ipv4Addr::new(
            *payload.get(8)?,
            *payload.get(9)?,
            *payload.get(10)?,
            *payload.get(11)?,
        );
        push_if(&mut tokens, "paylen", paylen, 8);
        push_if(&mut tokens, "reqid", reqid, 1);
        push_ip_if(&mut tokens, "targetip", tip, Ipv4Addr::new(10, 0, 0, 2));
    } else if opttype == 96 {
        let salvage = (*payload.get(6)? >> 4) & 0x0F;
        let segleft = *payload.get(7)? & 0x0F;
        push_if(&mut tokens, "paylen", paylen, 8);
        push_if(&mut tokens, "salvage", salvage, 0);
        push_if(&mut tokens, "segleft", segleft, 0);
    } else {
        push_if(&mut tokens, "paylen", paylen, 4);
    }
    Some(ProtocolDissection {
        protocol: Protocol::Dsr,
        tokens,
        residual_payload: payload.get(12..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
