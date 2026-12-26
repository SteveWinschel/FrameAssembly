//! 29West LBT Reliable Unicast (`lbtru`) reverse decompiler.
//!
//! Standard: Informatica Ultra Messaging LBT-RU Wire Protocol (UDP 14360-14389).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect an `lbtru` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lbtru(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let vm = *payload.first()?;
    let version = vm >> 4;
    let msgtype = vm & 0x0F;
    let nexthdr = *payload.get(1)?;
    let flags = c_be_u16(payload, 2)?;
    let sqn = c_be_u32(payload, 4)?;
    let trailsqn = c_be_u32(payload, 8)?;
    let leadsqn = c_be_u32(payload, 12)?;
    let sessionid = c_be_u32(payload, 16)?;

    let mut out = String::from("lbtru");
    push_if(&mut out, "version", version, 0);
    push_if(&mut out, "msgtype", msgtype, 0);
    push_if(&mut out, "nexthdr", nexthdr, 0);
    push_hex(&mut out, "flags", u64::from(flags), 0, 4);
    push_if(&mut out, "sqn", sqn, 0);
    push_if(&mut out, "trailsqn", trailsqn, 0);
    push_if(&mut out, "leadsqn", leadsqn, 0);
    push_if(&mut out, "sessionid", sessionid, 0);
    Some(sd(
        Protocol::Lbtru,
        out,
        payload.get(20..).unwrap_or(&[]).to_vec(),
    ))
}
