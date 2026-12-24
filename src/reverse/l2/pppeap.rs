//! EAP over PPP (`pppeap`) reverse decompiler.
//!
//! Standard: RFC 3748.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, parse_pppoe_session_body, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `pppeap` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pppeap(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::pppeap::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Pppeap,
            String::from("pppeap"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    let (session_id, ppp_proto, ppp_body) = parse_pppoe_session_body(payload)?;
    if ppp_proto != 0xC227 || ppp_body.len() < 4 {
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
    let mut tokens = String::from("pppeap");
    push_if(&mut tokens, "sessionid", session_id, 1);
    push_if(&mut tokens, "code", code, 1);
    push_if(&mut tokens, "ident", ident, 1);
    if !data.is_empty() {
        push_if(&mut tokens, "eaptype", *data.first()?, 1);
        push_bytes_if(&mut tokens, "typedata", data.get(1..)?, &[]);
    }
    Some(sd(Protocol::Pppeap, tokens, residual))
}
