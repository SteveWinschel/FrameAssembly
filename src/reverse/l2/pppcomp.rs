//! PPP Compressed Datagram (`pppcomp`) reverse decompiler.
//!
//! Standard: RFC 1962.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, parse_pppoe_session_body, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `pppcomp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pppcomp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::pppcomp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Pppcomp,
            String::from("pppcomp"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    let (session_id, ppp_proto, ppp_body) = parse_pppoe_session_body(payload)?;
    if ppp_proto != 0x00FD || ppp_body.is_empty() {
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
    let mut tokens = String::from("pppcomp");
    push_if(&mut tokens, "sessionid", session_id, 1);
    push_bytes_if(
        &mut tokens,
        "compbytes",
        ppp_body,
        &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07],
    );
    Some(sd(Protocol::Pppcomp, tokens, residual))
}
