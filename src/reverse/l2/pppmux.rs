//! PPP Multiplexing (`pppmux`) reverse decompiler.
//!
//! Standard: RFC 3153.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, parse_pppoe_session_body, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `pppmux` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pppmux(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::pppmux::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Pppmux,
            String::from("pppmux"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    let (session_id, ppp_proto, ppp_body) = parse_pppoe_session_body(payload)?;
    if ppp_proto != 0x0059 || ppp_body.is_empty() {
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
    let b0 = *ppp_body.first()?;
    let pff = (b0 & 0x80) != 0;
    let lxt = (b0 & 0x40) != 0;
    let (sub_len, hdr_len) = if lxt {
        let b1 = *ppp_body.get(1)?;
        ((usize::from(b0 & 0x3F) << 8) | usize::from(b1), 2usize)
    } else {
        (usize::from(b0 & 0x3F), 1usize)
    };
    let sub_end = hdr_len.checked_add(sub_len)?;
    if sub_end != ppp_body.len() {
        return None;
    }
    let sub = ppp_body.get(hdr_len..sub_end)?;
    let (subpid, subdata) = if pff {
        (c_be_u16(sub, 0)?, sub.get(2..)?)
    } else {
        (0x8021u16, sub)
    };
    let mut tokens = String::from("pppmux");
    push_if(&mut tokens, "sessionid", session_id, 1);
    push_bool_if(&mut tokens, "pff", pff, true);
    push_bool_if(&mut tokens, "lxt", lxt, false);
    push_if(&mut tokens, "subpid", subpid, 0x8021);
    push_bytes_if(&mut tokens, "subdata", subdata, &[0x01, 0x01, 0x00, 0x04]);
    Some(sd(Protocol::Pppmux, tokens, residual))
}
