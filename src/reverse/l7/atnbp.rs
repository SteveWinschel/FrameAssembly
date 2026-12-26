//! AppleTalk Name Binding Protocol (over UDP) (`atnbp`) reverse decompiler.
//!
//! Standard: Inside AppleTalk 2nd Ed. (NBP over UDP/DDP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Reads an AppleTalk NBP length-prefixed UTF-8 string (<= 31 bytes) from `buf` at `*off`.
fn read_pstr<'a>(buf: &'a [u8], off: &mut usize) -> Option<&'a str> {
    let len = usize::from(*buf.get(*off)?);
    if len > 31 {
        return None;
    }
    *off = off.checked_add(1)?;
    let end = off.checked_add(len)?;
    let s = core::str::from_utf8(buf.get(*off..end)?).ok()?;
    *off = end;
    Some(s)
}

/// Attempts to dissect an `atnbp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_atnbp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 10 {
        return None;
    }
    let b0 = *payload.first()?;
    let op = b0 >> 4;
    let count = b0 & 0x0F;
    if !(1..=4).contains(&op) || !(1..=15).contains(&count) {
        return None;
    }
    let tid = *payload.get(1)?;
    let net = c_be_u16(payload, 2)?;
    let node = *payload.get(4)?;
    let socket = *payload.get(5)?;
    let enumerator = *payload.get(6)?;
    let mut off = 7usize;
    let object = read_pstr(payload, &mut off)?;
    let objtype = read_pstr(payload, &mut off)?;
    let zone = read_pstr(payload, &mut off)?;

    let mut t = String::from("atnbp");
    push_if(&mut t, "op", op, 2);
    push_if(&mut t, "count", count, 1);
    push_if(&mut t, "tid", tid, 1);
    push_if(&mut t, "net", net, 1);
    push_if(&mut t, "node", node, 1);
    push_if(&mut t, "socket", socket, 2);
    push_if(&mut t, "enumerator", enumerator, 1);
    push_str_if(&mut t, "object", object, "=");
    push_str_if(&mut t, "objtype", objtype, "=");
    push_str_if(&mut t, "zone", zone, "*");
    Some(sd(
        Protocol::Atnbp,
        t,
        payload.get(off..).unwrap_or(&[]).to_vec(),
    ))
}
