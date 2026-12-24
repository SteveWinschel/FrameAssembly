//! Generic Access Network (GAN/UMA) (`uma`) reverse decompiler.
//!
//! Standard: 3GPP TS 44.318.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use alloc::vec::Vec;

/// Attempts to dissect a `uma` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_uma(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let plen = usize::from(c_be_u16(payload, 0)?);
    if plen < 2 || 2 + plen > payload.len() {
        return None;
    }
    let sp = *payload.get(2)?;
    let skip = sp >> 4;
    let pd = sp & 0x0F;
    let msgtype = *payload.get(3)?;
    let mut tokens = String::from("uma");
    match msgtype {
        0x11 => {}
        0x01 => push_flag_if(&mut tokens, "discovreq", true),
        0x02 => push_flag_if(&mut tokens, "discovacc", true),
        0x10 => push_flag_if(&mut tokens, "regrequest", true),
        0x12 => push_flag_if(&mut tokens, "regreject", true),
        0x14 => push_flag_if(&mut tokens, "deregister", true),
        0x74 => push_flag_if(&mut tokens, "keepalive", true),
        other => push_if(&mut tokens, "msgtype", other, 0x11),
    }
    push_if(&mut tokens, "pd", pd, 1);
    push_if(&mut tokens, "skip", skip, 0);
    push_bytes_if(&mut tokens, "ies", payload.get(4..2 + plen)?, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Uma,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
