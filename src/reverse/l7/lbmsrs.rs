//! 29West LBM Stateful Resolution Service (`lbmsrs`) reverse decompiler.
//!
//! Standard: Informatica Ultra Messaging SRS (RSocket framing over TCP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if, sd};

/// Attempts to dissect an `lbmsrs` RSocket-framed wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lbmsrs(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 17 {
        return None;
    }
    let frame_len = (usize::from(*payload.first()?) << 16)
        | (usize::from(*payload.get(1)?) << 8)
        | usize::from(*payload.get(2)?);
    let end = 3usize.checked_add(frame_len)?;
    if frame_len < 14 || end > payload.len() {
        return None;
    }
    let frame = payload.get(3..end)?;
    let streamid = c_be_u32(frame, 0)?;
    let type_flags = c_be_u16(frame, 4)?;
    let frametype = type_flags >> 10;
    let flags = type_flags & 0x03FF;
    let lastpos = c_be_u64(frame, 6)?;

    let mut out = String::from("lbmsrs");
    push_if(&mut out, "streamid", streamid, 0);
    push_if(&mut out, "frametype", frametype, 3);
    push_hex(&mut out, "flags", u64::from(flags), 0, 3);
    push_if(&mut out, "lastpos", lastpos, 0);

    if frame_len >= 29 {
        let msgid = c_be_u16(frame, 14)?;
        let clientid = c_be_u64(frame, 16)?;
        let domainid = c_be_u32(frame, 24)?;
        let mlen = usize::from(*frame.get(28)?);
        let mend = 29usize.checked_add(mlen)?;
        if mend != frame_len {
            return None;
        }
        let metadata = core::str::from_utf8(frame.get(29..mend)?).ok()?;
        push_if(&mut out, "msgid", msgid, 0);
        push_if(&mut out, "clientid", clientid, 0);
        push_if(&mut out, "domainid", domainid, 0);
        push_str_if(&mut out, "metadata", metadata, "");
    }
    Some(sd(
        Protocol::Lbmsrs,
        out,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
