//! PPP Password Authentication Protocol (`pap`) reverse decompiler.
//!
//! Standard: RFC 1334 §2.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, parse_pppoe_session_body};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `pap` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pap(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::pap::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Pap,
            String::from("pap"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    let (session_id, ppp_proto, ppp_body) = parse_pppoe_session_body(payload)?;
    if ppp_proto != 0xC023 || ppp_body.len() < 4 {
        return None;
    }
    let p_len = usize::from(c_be_u16(payload, 4)?);
    let frame_end = 6usize.checked_add(p_len)?;
    let raw_trailing = payload.get(frame_end..).unwrap_or(&[]);
    let residual = if raw_trailing.iter().all(|&b| b == 0) {
        Vec::new()
    } else {
        raw_trailing.to_vec()
    };
    let code = *ppp_body.first()?;
    let ident = *ppp_body.get(1)?;
    let cplen = usize::from(c_be_u16(ppp_body, 2)?);
    if cplen < 4 || cplen > ppp_body.len() {
        return None;
    }
    let data = ppp_body.get(4..cplen)?;
    let mut tokens = String::from("pap");
    push_if(&mut tokens, "sessionid", session_id, 1);
    push_if(&mut tokens, "code", code, 1);
    push_if(&mut tokens, "ident", ident, 1);
    if code == 1 {
        let ulen = usize::from(*data.first()?);
        let u_end = 1usize.checked_add(ulen)?;
        let peerid = core::str::from_utf8(data.get(1..u_end)?).ok()?;
        let plen = usize::from(*data.get(u_end)?);
        let p_start = u_end.checked_add(1)?;
        let p_end = p_start.checked_add(plen)?;
        if p_end != data.len() {
            return None;
        }
        let password = core::str::from_utf8(data.get(p_start..p_end)?).ok()?;
        push_str_if(&mut tokens, "peerid", peerid, "user");
        push_str_if(&mut tokens, "password", password, "pass");
    } else {
        let mlen = usize::from(*data.first()?);
        let m_end = 1usize.checked_add(mlen)?;
        if m_end != data.len() {
            return None;
        }
        let msg = core::str::from_utf8(data.get(1..m_end)?).ok()?;
        push_str_if(&mut tokens, "message", msg, "");
    }
    Some(sd(Protocol::Pap, tokens, residual))
}
