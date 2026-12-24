//! PPP Van Jacobson Uncompressed TCP/IP (`vjuc`) reverse decompiler.
//!
//! Standard: RFC 1144.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, parse_pppoe_session_body, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `vjuc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vjuc(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::vjuc::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Vjuc,
            String::from("vjuc"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    let (session_id, ppp_proto, ppp_body) = parse_pppoe_session_body(payload)?;
    if ppp_proto != 0x002F || ppp_body.len() < 20 {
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
    let mut tokens = String::from("vjuc");
    push_if(&mut tokens, "sessionid", session_id, 1);
    let conn = *ppp_body.get(9)?;
    let mut normalized = ppp_body.to_vec();
    if let Some(slot) = normalized.get_mut(9) {
        *slot = 0;
    }
    if normalized == def[8..48] {
        push_if(&mut tokens, "conn", conn, 0);
    } else {
        push_bytes_if(&mut tokens, "hdrhex", ppp_body, &[]);
    }
    Some(sd(Protocol::Vjuc, tokens, residual))
}
