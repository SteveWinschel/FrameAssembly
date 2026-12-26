//! Kermit File Transfer Protocol (`kermit`) reverse decompiler.
//!
//! Standard: RFC 2839 / Columbia Kermit Spec (<https://www.kermitproject.org/kproto.pdf>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if, sd};

/// Attempts to dissect a `kermit` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_kermit(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let mark = *payload.first()?;
    let pktlen = *payload.get(1)?;
    let seq_raw = *payload.get(2)?;
    let pkttype = *payload.get(3)?;
    if mark != 0x01 || !(32..=95).contains(&seq_raw) || !b"SYNFDBERCIXZ".contains(&pkttype) {
        return None;
    }
    let body_end = 4usize.checked_add(usize::from(pktlen))?;
    let cr_pos = payload
        .get(4..)?
        .iter()
        .position(|&b| b == 0x0D)?
        .checked_add(4)?;
    let (body, consumed) = if body_end < payload.len() && payload.get(body_end) == Some(&0x0D) {
        (payload.get(4..body_end)?, body_end.checked_add(1)?)
    } else {
        (payload.get(4..cr_pos)?, cr_pos.checked_add(1)?)
    };
    let seqno = seq_raw.saturating_sub(32);
    let ptype_str = core::str::from_utf8(core::slice::from_ref(&pkttype)).ok()?;
    let auto_len = u8::try_from(body.len()).ok()?;

    let mut out = String::from("kermit");
    if pktlen != auto_len {
        push_if(&mut out, "pktlen", pktlen, auto_len);
    }
    push_if(&mut out, "seqno", seqno, 0);
    push_str_if(&mut out, "pkttype", ptype_str, "S");

    if pkttype == b'S' && body.len() == 6 && body.get(4..6) == Some(b"-#") {
        let maxl = body.first()?.saturating_sub(32);
        let timeo = body.get(1)?.saturating_sub(32);
        let npad = body.get(2)?.saturating_sub(32);
        let eol = *body.get(3)?;
        push_if(&mut out, "maxl", maxl, 94);
        push_if(&mut out, "timeo", timeo, 10);
        push_if(&mut out, "npad", npad, 0);
        push_hex(&mut out, "eol", u64::from(eol), 0x40, 2);
    } else if !body.is_empty() {
        let check_len = if body.ends_with(b"-#") { 2 } else { 1 }.min(body.len());
        let split = body.len().checked_sub(check_len)?;
        let data = core::str::from_utf8(body.get(..split)?).ok()?;
        let check = core::str::from_utf8(body.get(split..)?).ok()?;
        push_str_if(&mut out, "data", data, "");
        push_str_if(&mut out, "check", check, "#");
    }
    Some(sd(
        Protocol::Kermit,
        out,
        payload.get(consumed..).unwrap_or(&[]).to_vec(),
    ))
}
