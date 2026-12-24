//! IPDR/SP Streaming Protocol (`ipdr`) reverse decompiler.
//!
//! Standard: TM Forum IPDR/SP 2.0.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use alloc::vec::Vec;

/// Attempts to dissect a `ipdr` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ipdr(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let version = *payload.first()?;
    let msgid = *payload.get(1)?;
    let sessionid = *payload.get(2)?;
    let flags = *payload.get(3)?;
    let total = usize::try_from(c_be_u32(payload, 4)?).ok()?;
    if total < 8 || total > payload.len() {
        return None;
    }
    let mut tokens = String::from("ipdr");
    match msgid {
        0x40 => {}
        0x05 => push_flag_if(&mut tokens, "connect", true),
        0x06 => push_flag_if(&mut tokens, "connectresp", true),
        0x07 => push_flag_if(&mut tokens, "disconnect", true),
        0x08 => push_flag_if(&mut tokens, "sessionstart", true),
        0x09 => push_flag_if(&mut tokens, "sessionstop", true),
        0x10 => push_flag_if(&mut tokens, "template", true),
        0x21 => push_flag_if(&mut tokens, "dataack", true),
        other => push_if(&mut tokens, "msgid", other, 0x40),
    }
    push_if(&mut tokens, "version", version, 2);
    push_if(&mut tokens, "sessionid", sessionid, 0);
    push_if(&mut tokens, "flags", flags, 0);
    push_bytes_if(&mut tokens, "body", payload.get(8..total)?, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Ipdr,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
