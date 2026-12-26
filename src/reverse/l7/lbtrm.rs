//! 29West LBT Reliable Multicast (`lbtrm`) reverse decompiler.
//!
//! Standard: Informatica Ultra Messaging LBT-RM Wire Protocol (UDP 14400).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `lbtrm` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lbtrm(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let vm = *payload.first()?;
    let version = vm >> 4;
    let msgtype = vm & 0x0F;
    let nexthdr = *payload.get(1)?;
    let ucastport = c_be_u16(payload, 2)?;
    let sessionid = c_be_u32(payload, 4)?;
    let sqn = c_be_u32(payload, 8)?;
    let trailsqn = c_be_u32(payload, 12)?;
    let leadsqn = c_be_u32(payload, 16)?;

    let mut out = String::from("lbtrm");
    push_if(&mut out, "version", version, 0);
    push_if(&mut out, "msgtype", msgtype, 0);
    push_if(&mut out, "nexthdr", nexthdr, 0);
    push_if(&mut out, "ucastport", ucastport, 0);
    push_if(&mut out, "sessionid", sessionid, 0);
    push_if(&mut out, "sqn", sqn, 0);
    push_if(&mut out, "trailsqn", trailsqn, 0);
    push_if(&mut out, "leadsqn", leadsqn, 0);
    let consumed = if payload.len() == 21 {
        push_if(&mut out, "fectype", *payload.get(20)?, 0);
        21usize
    } else {
        20usize
    };
    Some(sd(
        Protocol::Lbtrm,
        out,
        payload.get(consumed..).unwrap_or(&[]).to_vec(),
    ))
}
