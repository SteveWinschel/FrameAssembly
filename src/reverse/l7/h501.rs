//! ITU-T H.501 Mobility (`h501`) reverse decompiler.
//!
//! Standard: ITU-T Recommendation H.501 (Annex G).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_flag_if};
use crate::reverse::l7::push_str_mod;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `h501` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_h501(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let msgtype = *payload.first()?;
    let ver_byte = *payload.get(1)?;
    let seqnum = c_be_u16(payload, 2)?;
    let opt_flags = *payload.get(4)?;
    if msgtype > 0x1F
        || (ver_byte & 0x0F) != 0x03
        || (opt_flags & 0xF8) != 0
        || payload.get(5..8) != Some(&[0u8; 3])
    {
        return None;
    }
    let annexgver = ver_byte >> 4;
    let mut out = String::from("h501");
    push_if(&mut out, "msgtype", msgtype, 0);
    push_if(&mut out, "annexgver", annexgver, 0);
    push_if(&mut out, "seqnum", seqnum, 0);
    let mut pos = 8usize;
    if (opt_flags & 0x01) != 0 {
        let hc = *payload.get(pos)?;
        pos = pos.checked_add(1)?;
        let _ = write!(out, " hopcount {hc}");
    }
    if (opt_flags & 0x02) != 0 {
        let len = usize::from(*payload.get(pos)?);
        pos = pos.checked_add(1)?;
        let end = pos.checked_add(len)?;
        let addr = core::str::from_utf8(payload.get(pos..end)?).ok()?;
        push_str_mod(&mut out, "replyaddr", addr);
        pos = end;
    }
    if (opt_flags & 0x04) != 0 {
        if *payload.get(pos)? != 0x01 {
            return None;
        }
        pos = pos.checked_add(1)?;
        push_flag_if(&mut out, "nonstandard", true);
    }
    Some(sd(
        Protocol::H501,
        out,
        payload.get(pos..).unwrap_or(&[]).to_vec(),
    ))
}
