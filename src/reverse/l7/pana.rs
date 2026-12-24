//! PANA (Protocol for Carrying Authentication for Network Access) (`pana`) reverse decompiler.
//!
//! Standard: RFC 5191 (UDP `716`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Formats a PANA message type `u16`.
fn msgtype_name(val: u16, is_req: bool) -> String {
    match (val, is_req) {
        (1, _) => String::from("pci"),
        (2, true) => String::from("par"),
        (2, false) => String::from("pan"),
        (3, true) => String::from("ptr"),
        (3, false) => String::from("pta"),
        (4, true) => String::from("pnr"),
        (4, false) => String::from("pna"),
        (other, _) => other.to_string(),
    }
}

/// Attempts to dissect a `pana` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pana(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 || payload.get(0..2) != Some(&[0x00, 0x00]) {
        return None;
    }
    let msg_len = usize::from(c_be_u16(payload, 2)?);
    if msg_len < 16 || msg_len > payload.len() {
        return None;
    }
    let flags = c_be_u16(payload, 4)?;
    let msgtype = c_be_u16(payload, 6)?;
    let sessionid = c_be_u32(payload, 8)?;
    let seqno = c_be_u32(payload, 12)?;
    let avps = payload.get(16..msg_len)?;
    let is_req = (flags & 0x8000) != 0;

    let mut t = String::from("pana");
    push_if(&mut t, "flags", flags & 0x07FF, 0);
    push_bool_if(&mut t, "request", is_req, true);
    push_bool_if(&mut t, "start", (flags & 0x4000) != 0, false);
    push_bool_if(&mut t, "complete", (flags & 0x2000) != 0, false);
    push_bool_if(&mut t, "auth", (flags & 0x1000) != 0, false);
    push_bool_if(&mut t, "ping", (flags & 0x0800) != 0, false);
    let mn = msgtype_name(msgtype, is_req);
    push_str_if(&mut t, "msgtype", &mn, "pci");
    push_if(&mut t, "sessionid", sessionid, 0);
    push_if(&mut t, "seqno", seqno, 1);
    push_bytes_if(&mut t, "avps", avps, &[]);

    Some(sd(
        Protocol::Pana,
        t,
        payload.get(msg_len..).unwrap_or(&[]).to_vec(),
    ))
}
