//! PPP Vendor-Specific Network Protocol (`vsnp`) reverse decompiler.
//!
//! Standard: 3GPP2 X.S0011 / RFC 3772.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, parse_pppoe_session_body, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `vsnp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vsnp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::vsnp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Vsnp,
            String::from("vsnp"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    let (session_id, ppp_proto, ppp_body) = parse_pppoe_session_body(payload)?;
    if ppp_proto != 0x005B || ppp_body.is_empty() {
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
    let mut tokens = String::from("vsnp");
    push_if(&mut tokens, "sessionid", session_id, 1);
    push_if(&mut tokens, "pdnid", *ppp_body.first()?, 1);
    push_bytes_if(
        &mut tokens,
        "vsnpdata",
        ppp_body.get(1..)?,
        &[0x00, 0x00, 0x00, 0x00, 0x00],
    );
    Some(sd(Protocol::Vsnp, tokens, residual))
}
