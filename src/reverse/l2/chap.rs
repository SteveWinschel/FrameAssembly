//! PPP Challenge Handshake Authentication Protocol (`chap`) reverse decompiler.
//!
//! Standard: RFC 1994.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, parse_pppoe_session_body, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `chap` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_chap(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::chap::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Chap,
            String::from("chap"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    let (session_id, ppp_proto, ppp_body) = parse_pppoe_session_body(payload)?;
    if ppp_proto != 0xC223 || ppp_body.len() < 4 {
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
    let mut tokens = String::from("chap");
    push_if(&mut tokens, "sessionid", session_id, 1);
    push_if(&mut tokens, "code", code, 1);
    push_if(&mut tokens, "ident", ident, 1);
    if matches!(code, 1 | 2) {
        let vlen = usize::from(*data.first()?);
        let val_end = 1usize.checked_add(vlen)?;
        let val = data.get(1..val_end)?;
        let name = core::str::from_utf8(data.get(val_end..)?).ok()?;
        push_bytes_if(
            &mut tokens,
            "value",
            val,
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        );
        push_str_if(&mut tokens, "peername", name, "peer");
    } else if !data.is_empty() {
        let msg = core::str::from_utf8(data).ok()?;
        push_str_if(&mut tokens, "message", msg, "");
    }
    Some(sd(Protocol::Chap, tokens, residual))
}
