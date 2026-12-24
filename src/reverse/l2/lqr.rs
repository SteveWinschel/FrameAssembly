//! PPP Link Quality Report (`lqr`) reverse decompiler.
//!
//! Standard: RFC 1989.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, parse_pppoe_session_body};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `lqr` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lqr(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::lqr::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Lqr,
            String::from("lqr"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    let (session_id, ppp_proto, ppp_body) = parse_pppoe_session_body(payload)?;
    if ppp_proto != 0xC025 || ppp_body.len() < 48 {
        return None;
    }
    if c_be_u32(ppp_body, 36)? != 0 {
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
    let mut tokens = String::from("lqr");
    push_if(&mut tokens, "sessionid", session_id, 1);
    push_if(&mut tokens, "magicnum", c_be_u32(ppp_body, 0)?, 0x1234_5678);
    push_if(&mut tokens, "lastoutlqrs", c_be_u32(ppp_body, 4)?, 1);
    push_if(&mut tokens, "lastoutpkts", c_be_u32(ppp_body, 8)?, 10);
    push_if(&mut tokens, "lastoutocts", c_be_u32(ppp_body, 12)?, 10);
    push_if(&mut tokens, "peerinlqrs", c_be_u32(ppp_body, 16)?, 500);
    push_if(&mut tokens, "peerinpkts", c_be_u32(ppp_body, 20)?, 1);
    push_if(&mut tokens, "peerindisc", c_be_u32(ppp_body, 24)?, 20);
    push_if(&mut tokens, "peerinerrs", c_be_u32(ppp_body, 28)?, 20);
    push_if(&mut tokens, "peerinocts", c_be_u32(ppp_body, 32)?, 1000);
    push_if(&mut tokens, "peeroutpkts", c_be_u32(ppp_body, 40)?, 20);
    push_if(&mut tokens, "peeroutocts", c_be_u32(ppp_body, 44)?, 1000);
    Some(sd(Protocol::Lqr, tokens, residual))
}
