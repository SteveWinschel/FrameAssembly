//! PPP Multiplexing Control Protocol (`pppmuxcp`) reverse decompiler.
//!
//! Standard: RFC 3153.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, parse_pppoe_session_body, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `pppmuxcp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pppmuxcp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::pppmuxcp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Pppmuxcp,
            String::from("pppmuxcp"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    let (session_id, ppp_proto, ppp_body) = parse_pppoe_session_body(payload)?;
    if ppp_proto != 0x8059 || ppp_body.len() < 4 {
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
    let opts = ppp_body.get(4..cplen)?;
    let mut defaultpid = 0x0021u16;
    let mut optdata = Vec::new();
    let mut off = 0usize;
    while off < opts.len() {
        let ot = *opts.get(off)?;
        let ol = usize::from(*opts.get(off + 1)?);
        let end = off.checked_add(ol)?;
        if ol < 2 || end > opts.len() {
            return None;
        }
        let tlv = opts.get(off..end)?;
        let val = opts.get(off + 2..end)?;
        match (ot, val.len()) {
            (1, 2) => {
                defaultpid = c_be_u16(val, 0)?;
            }
            _ => optdata.extend_from_slice(tlv),
        }
        off = end;
    }
    let mut tokens = String::from("pppmuxcp");
    push_if(&mut tokens, "sessionid", session_id, 1);
    push_if(&mut tokens, "code", code, 1);
    push_if(&mut tokens, "ident", ident, 1);
    push_if(&mut tokens, "defaultpid", defaultpid, 0x0021);
    push_bytes_if(&mut tokens, "optdata", &optdata, &[]);
    Some(sd(Protocol::Pppmuxcp, tokens, residual))
}
