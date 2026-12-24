//! PPP Van Jacobson Compressed TCP/IP (`vjc`) reverse decompiler.
//!
//! Standard: RFC 1144.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, parse_pppoe_session_body, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `vjc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vjc(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::vjc::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Vjc,
            String::from("vjc"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    let (session_id, ppp_proto, ppp_body) = parse_pppoe_session_body(payload)?;
    if ppp_proto != 0x002D || ppp_body.len() < 4 {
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
    let mut tokens = String::from("vjc");
    push_if(&mut tokens, "sessionid", session_id, 1);
    push_if(&mut tokens, "change", *ppp_body.first()?, 8);
    push_if(&mut tokens, "conn", *ppp_body.get(1)?, 1);
    push_if(&mut tokens, "tcpcsum", c_be_u16(ppp_body, 2)?, 0x1234);
    push_bytes_if(
        &mut tokens,
        "deltas",
        ppp_body.get(4..)?,
        &[0x00, 0x01, 0x00, 0x01],
    );
    Some(sd(Protocol::Vjc, tokens, residual))
}
