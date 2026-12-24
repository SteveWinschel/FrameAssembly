//! Low-Level Reader Protocol (`llrp`) reverse decompiler.
//!
//! Standard: GS1 EPCglobal LLRP v1.0.1.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;

/// Attempts to dissect a `llrp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_llrp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 10 {
        return None;
    }
    let b0 = *payload.first()?;
    let version = (b0 >> 2) & 0x07;
    let msgtype = (u16::from(b0 & 0x03) << 8) | u16::from(*payload.get(1)?);
    let total = usize::try_from(c_be_u32(payload, 2)?).ok()?;
    if total < 10 || total > payload.len() {
        return None;
    }
    let msgid = c_be_u32(payload, 6)?;
    let mut tokens = String::from("llrp");
    match msgtype {
        62 => {}
        1 => push_flag_if(&mut tokens, "getreadercaps", true),
        2 => push_flag_if(&mut tokens, "getreaderconf", true),
        3 => push_flag_if(&mut tokens, "setreaderconf", true),
        20 => push_flag_if(&mut tokens, "addrospec", true),
        22 => push_flag_if(&mut tokens, "startrospec", true),
        23 => push_flag_if(&mut tokens, "stoprospec", true),
        24 => push_flag_if(&mut tokens, "enablerospec", true),
        61 => push_flag_if(&mut tokens, "roaccessrpt", true),
        63 => push_flag_if(&mut tokens, "readernotify", true),
        72 => push_flag_if(&mut tokens, "keepaliveack", true),
        other => push_if(&mut tokens, "msgtype", other, 62),
    }
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "msgid", msgid, 1);
    Some(ProtocolDissection {
        protocol: Protocol::Llrp,
        tokens,
        residual_payload: payload.get(10..total)?.to_vec(),
        explicit_transport: None,
    })
}
