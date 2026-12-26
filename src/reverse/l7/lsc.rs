//! Pegasus Lightweight Stream Control (`lsc`) reverse decompiler.
//!
//! Standard: Time Warner / Pegasus Lightweight Stream Control (LSC, CableLabs).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `lsc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lsc(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let version = *payload.first()?;
    if !(1..=2).contains(&version) {
        return None;
    }
    let transid = *payload.get(1)?;
    let opcode = *payload.get(2)?;
    let statuscode = *payload.get(3)?;
    let streamhandle = c_be_u32(payload, 4)?;
    let startnpt = i32::from_be_bytes(c_be_u32(payload, 8)?.to_be_bytes());
    let stopnpt = i32::from_be_bytes(c_be_u32(payload, 12)?.to_be_bytes());
    let currentnpt = i32::from_be_bytes(c_be_u32(payload, 16)?.to_be_bytes());
    let scalenum = i16::from_be_bytes(c_be_u16(payload, 20)?.to_be_bytes());
    let scaledenum = c_be_u16(payload, 22)?;

    let mut out = String::from("lsc");
    push_if(&mut out, "version", version, 1);
    push_if(&mut out, "transid", transid, 1);
    push_if(&mut out, "opcode", opcode, 1);
    push_if(&mut out, "statuscode", statuscode, 0);
    push_if(&mut out, "streamhandle", streamhandle, 0x64);
    push_if(&mut out, "startnpt", startnpt, 0);
    push_if(&mut out, "stopnpt", stopnpt, 0);
    push_if(&mut out, "currentnpt", currentnpt, 0);
    push_if(&mut out, "scalenum", scalenum, 0);
    push_if(&mut out, "scaledenum", scaledenum, 0);
    let consumed = if payload.len() == 25 {
        push_if(&mut out, "mode", *payload.get(24)?, 0);
        25usize
    } else {
        24usize
    };
    Some(sd(
        Protocol::Lsc,
        out,
        payload.get(consumed..).unwrap_or(&[]).to_vec(),
    ))
}
