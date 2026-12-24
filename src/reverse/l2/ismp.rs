//! Cabletron / Enterasys InterSwitch Message Protocol (ISMP) (`ismp`) reverse decompiler.
//!
//! Standard: Cabletron ISMP Wire Format (0x81FD).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `ismp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ismp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 18 {
        return None;
    }
    let ver = *payload.get(1)?;
    let msgtype = *payload.get(3)?;
    let seqnum = c_be_u16(payload, 4)?;
    let code = c_be_u16(payload, 6)?;
    let edpver = *payload.get(8)?;
    let edptype = *payload.get(9)?;
    let holdtime = c_be_u16(payload, 10)?;
    let ip = Ipv4Addr::new(
        *payload.get(12)?,
        *payload.get(13)?,
        *payload.get(14)?,
        *payload.get(15)?,
    );
    let vlanid = c_be_u16(payload, 16)? & 0x0FFF;
    let mut tokens = String::from("ismp");
    push_if(&mut tokens, "version", ver, 1);
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_if(&mut tokens, "seqnum", seqnum, 0);
    push_if(&mut tokens, "code", code, 0);
    push_if(&mut tokens, "edpver", edpver, 0);
    push_if(&mut tokens, "edptype", edptype, 0);
    push_if(&mut tokens, "holdtime", holdtime, 0);
    push_ip_if(&mut tokens, "ipaddr", ip, Ipv4Addr::UNSPECIFIED);
    push_if(&mut tokens, "vlanid", vlanid, 0);
    if payload.len() < 46 {
        push_if(
            &mut tokens,
            "padlen",
            payload.len().saturating_sub(6) as u8,
            40,
        );
    }
    let consumed = 46usize.min(payload.len());
    Some(ProtocolDissection {
        protocol: Protocol::Ismp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
