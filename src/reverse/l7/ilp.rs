//! OMA Internal Location Protocol (`ilp`) reverse decompiler.
//!
//! Standard: OMA ILP v2.0.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use alloc::vec::Vec;

/// Attempts to dissect a `ilp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ilp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let total = usize::from(c_be_u16(payload, 0)?);
    if total < 8 || total > payload.len() {
        return None;
    }
    let major = *payload.get(2)?;
    let minor = *payload.get(3)?;
    let servind = *payload.get(4)?;
    let choice = *payload.get(5)?;
    let sessionid = c_be_u16(payload, 6)?;
    let mut tokens = String::from("ilp");
    push_if(&mut tokens, "major", major, 0);
    push_if(&mut tokens, "minor", minor, 0);
    push_if(&mut tokens, "servind", servind, 0);
    match choice {
        0 => {}
        1 => push_flag_if(&mut tokens, "pres", true),
        2 => push_flag_if(&mut tokens, "pinit", true),
        3 => push_flag_if(&mut tokens, "ppos", true),
        4 => push_flag_if(&mut tokens, "pend", true),
        _ => return None,
    }
    push_if(&mut tokens, "sessionid", sessionid, 0);
    let tail = payload.get(8..total)?;
    let is_default_pad = tail.len() == 12 && tail.iter().all(|&b| b == 0);
    if !is_default_pad {
        push_bytes_if(&mut tokens, "pdubytes", tail, &[]);
    }
    Some(ProtocolDissection {
        protocol: Protocol::Ilp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
