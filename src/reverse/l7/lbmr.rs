//! 29West LBM Topic Resolution (`lbmr`) reverse decompiler.
//!
//! Standard: Informatica Ultra Messaging (29West) LBMR Wire Protocol (UDP 12965).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect an `lbmr` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lbmr(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let vm = *payload.first()?;
    let flags = *payload.get(1)?;
    if (flags & 0x7F) != 0 {
        return None;
    }
    let version = vm >> 4;
    let msgtype = vm & 0x0F;
    let tqrs = *payload.get(2)?;
    let tirs = c_be_u16(payload, 3)?;
    let qqrs = *payload.get(5)?;
    let qirs = c_be_u16(payload, 6)?;

    let mut out = String::from("lbmr");
    push_if(&mut out, "version", version, 1);
    push_if(&mut out, "msgtype", msgtype, 0);
    push_flag_if(&mut out, "opts", (flags & 0x80) != 0);
    push_if(&mut out, "tqrs", tqrs, 0);
    push_if(&mut out, "tirs", tirs, 0);
    push_if(&mut out, "qqrs", qqrs, 0);
    push_if(&mut out, "qirs", qirs, 0);

    let rest = payload.get(8..)?;
    let consumed = if rest.len() >= 7 {
        let tlen = usize::from(*rest.get(6)?);
        let end = 7usize.checked_add(tlen)?;
        if end == rest.len()
            && let Ok(topic) = core::str::from_utf8(rest.get(7..end)?)
        {
            let sessionid = c_be_u32(rest, 0)?;
            let txport = c_be_u16(rest, 4)?;
            push_if(&mut out, "sessionid", sessionid, 0);
            push_if(&mut out, "txport", txport, 0);
            push_str_if(&mut out, "topic", topic, "");
            8usize.checked_add(end)?
        } else {
            8usize
        }
    } else {
        8usize
    };
    Some(sd(
        Protocol::Lbmr,
        out,
        payload.get(consumed..).unwrap_or(&[]).to_vec(),
    ))
}
