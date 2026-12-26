//! RSerPool Component Status Protocol (`compstatus`) reverse decompiler.
//!
//! Standard: RSerPool / RSPLIB Component Status Protocol (UDP 2960).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if, sd};

/// Parses a NUL-padded UTF-8 string slice from `bytes`.
fn parse_cstr(bytes: &[u8]) -> Option<&str> {
    let trimmed = match bytes.iter().position(|&b| b == 0) {
        Some(n) => bytes.get(..n)?,
        None => bytes,
    };
    core::str::from_utf8(trimmed).ok()
}

/// Attempts to dissect a `compstatus` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_compstatus(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 288 {
        return None;
    }
    let msgtype = *payload.first()?;
    let flags = *payload.get(1)?;
    let length = usize::from(c_be_u16(payload, 2)?);
    if !(1..=2).contains(&msgtype) || length < 288 || length > payload.len() {
        return None;
    }
    let version = c_be_u32(payload, 4)?;
    let senderid = c_be_u64(payload, 8)?;
    let senderts = c_be_u64(payload, 16)?;
    let interval = c_be_u64(payload, 24)?;
    let location = parse_cstr(payload.get(32..160)?)?;
    let status = parse_cstr(payload.get(160..288)?)?;

    let mut t = String::from("compstatus");
    push_if(&mut t, "msgtype", msgtype, 1);
    push_hex(&mut t, "flags", u64::from(flags), 0, 2);
    push_hex(&mut t, "version", u64::from(version), 0x0200, 4);
    push_if(&mut t, "senderid", senderid, 0);
    push_if(&mut t, "senderts", senderts, 0);
    push_if(&mut t, "interval", interval, 0);
    push_str_if(&mut t, "location", location, "");
    push_str_if(&mut t, "status", status, "");

    if length >= 292 {
        let workload = c_be_u16(payload, 288)?;
        let assoccount = c_be_u16(payload, 290)?;
        push_if(&mut t, "workload", workload, 0);
        push_if(&mut t, "assoccount", assoccount, 0);
    }

    Some(sd(
        Protocol::Compstatus,
        t,
        payload.get(length..).unwrap_or(&[]).to_vec(),
    ))
}
