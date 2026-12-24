//! PPP Shiva Password Authentication Protocol (`spap`) reverse decompiler.
//!
//! Standard: IANA PPP (Shiva SPAP).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, parse_pppoe_session_body, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `spap` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_spap(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::spap::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Spap,
            String::from("spap"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    let (session_id, ppp_proto, ppp_body) = parse_pppoe_session_body(payload)?;
    if ppp_proto != 0xC027 || ppp_body.len() < 4 {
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
    let cplen = c_be_u16(ppp_body, 2)?;
    if cplen < 4 {
        return None;
    }
    let opt_end = usize::from(cplen).min(ppp_body.len());
    let opts = ppp_body.get(4..opt_end)?;
    let expected_len = u16::try_from(4usize.saturating_add(opts.len())).ok()?;
    let mut tokens = String::from("spap");
    push_if(&mut tokens, "sessionid", session_id, 1);
    push_if(&mut tokens, "code", code, 1);
    push_if(&mut tokens, "ident", ident, 1);
    if !opts.is_empty() {
        if opts.len() < 2 || usize::from(*opts.get(1)?) != opts.len() {
            return None;
        }
        let opt_type = *opts.first()?;
        let opt_val = opts.get(2..)?;
        if opt_type == 1 && opt_val.is_empty() {
            return None;
        }
        push_if(&mut tokens, "cplen", cplen, expected_len);
        push_if(&mut tokens, "opttype", opt_type, 1);
        push_bytes_if(&mut tokens, "optdata", opt_val, &[]);
    } else {
        push_if(&mut tokens, "cplen", cplen, expected_len);
    }
    Some(sd(Protocol::Spap, tokens, residual))
}
