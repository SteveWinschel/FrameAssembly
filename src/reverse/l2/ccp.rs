//! PPP Compression Control Protocol (`ccp`) reverse decompiler.
//!
//! Standard: RFC 1962.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, parse_pppoe_session_body, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `ccp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ccp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::ccp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Ccp,
            String::from("ccp"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    let (session_id, ppp_proto, ppp_body) = parse_pppoe_session_body(payload)?;
    if ppp_proto != 0x80FD || ppp_body.len() < 6 {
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
    if cplen < 6 || cplen > ppp_body.len() {
        return None;
    }
    let comptype = *ppp_body.get(4)?;
    let opt_len = usize::from(*ppp_body.get(5)?);
    if opt_len < 2 || 4usize.checked_add(opt_len)? != cplen {
        return None;
    }
    let opt_val = ppp_body.get(6..cplen)?;
    if opt_val.is_empty() {
        return None;
    }
    let mut tokens = String::from("ccp");
    push_if(&mut tokens, "sessionid", session_id, 1);
    push_if(&mut tokens, "code", code, 1);
    push_if(&mut tokens, "ident", ident, 1);
    push_if(&mut tokens, "comptype", comptype, 26);
    push_bytes_if(&mut tokens, "optdata", opt_val, &[0x78, 0x00]);
    Some(sd(Protocol::Ccp, tokens, residual))
}
