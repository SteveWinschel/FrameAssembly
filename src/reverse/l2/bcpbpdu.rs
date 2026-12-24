//! PPP Bridging Control Protocol Bridged PDU (`bcpbpdu`) reverse decompiler.
//!
//! Standard: RFC 3518.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, parse_pppoe_session_body, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `bcpbpdu` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bcpbpdu(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::bcpbpdu::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Bcpbpdu,
            String::from("bcpbpdu"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    let (session_id, ppp_proto, ppp_body) = parse_pppoe_session_body(payload)?;
    if ppp_proto != 0x0031 || ppp_body.len() < 2 {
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
    let mut tokens = String::from("bcpbpdu");
    push_if(&mut tokens, "sessionid", session_id, 1);
    push_if(&mut tokens, "bcpflags", *ppp_body.first()?, 0);
    push_if(&mut tokens, "mactype", *ppp_body.get(1)?, 1);
    push_bytes_if(&mut tokens, "innerhex", ppp_body.get(2..)?, &def[10..]);
    Some(sd(Protocol::Bcpbpdu, tokens, residual))
}
