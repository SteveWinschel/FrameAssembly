//! PPP Multilink Protocol (`pppmp`) reverse decompiler.
//!
//! Standard: RFC 1990.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, parse_pppoe_session_body, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `pppmp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pppmp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::pppmp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Pppmp,
            String::from("pppmp"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    let (session_id, ppp_proto, ppp_body) = parse_pppoe_session_body(payload)?;
    if ppp_proto != 0x003D || ppp_body.len() < 6 {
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
    let fragflags = *ppp_body.first()?;
    let mpseq = u32::from_be_bytes([0, *ppp_body.get(1)?, *ppp_body.get(2)?, *ppp_body.get(3)?]);
    let innerpid = c_be_u16(ppp_body, 4)?;
    let fragdata = ppp_body.get(6..)?;
    let mut tokens = String::from("pppmp");
    push_if(&mut tokens, "sessionid", session_id, 1);
    push_if(&mut tokens, "fragflags", fragflags, 0xC0);
    push_if(&mut tokens, "mpseq", mpseq, 1);
    push_if(&mut tokens, "innerpid", innerpid, 0x8021);
    push_bytes_if(&mut tokens, "fragdata", fragdata, &[0x01, 0x01, 0x00, 0x04]);
    Some(sd(Protocol::Pppmp, tokens, residual))
}
