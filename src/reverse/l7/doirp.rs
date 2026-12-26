//! Digital Object Identifier Resolution Protocol (`doirp`) reverse decompiler.
//!
//! Standard: RFC 3652 Handle System / DONA DO-IRP (UDP/TCP 2641).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `doirp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_doirp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 44 {
        return None;
    }
    let majver = *payload.first()?;
    let minver = *payload.get(1)?;
    if !(2..=3).contains(&majver) || minver > 1 {
        return None;
    }
    let msgflags = c_be_u16(payload, 2)?;
    let sessionid = c_be_u32(payload, 4)?;
    let reqid = c_be_u32(payload, 8)?;
    let seqno = c_be_u32(payload, 12)?;
    let msglen = usize::try_from(c_be_u32(payload, 16)?).ok()?;
    if msglen < 24 {
        return None;
    }
    let end = 20usize.checked_add(msglen)?;
    if end > payload.len() {
        return None;
    }
    let opcode = c_be_u32(payload, 20)?;
    let respcode = c_be_u32(payload, 24)?;
    let opflag = c_be_u32(payload, 28)?;
    let siteinfover = c_be_u32(payload, 32)?;
    let body = payload.get(44..end)?;

    let mut t = String::from("doirp");
    push_if(&mut t, "majver", majver, 2);
    push_if(&mut t, "minver", minver, 1);
    push_hex(&mut t, "msgflags", u64::from(msgflags), 0, 4);
    push_if(&mut t, "sessionid", sessionid, 0);
    push_if(&mut t, "reqid", reqid, 1);
    push_if(&mut t, "seqno", seqno, 0);
    push_if(&mut t, "opcode", opcode, 1);
    push_if(&mut t, "respcode", respcode, 0);
    push_hex(&mut t, "opflag", u64::from(opflag), 0, 8);
    push_if(&mut t, "siteinfover", siteinfover, 0);
    push_bytes_if(&mut t, "body", body, &[]);
    Some(sd(
        Protocol::Doirp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
