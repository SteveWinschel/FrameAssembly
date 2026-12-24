//! Kerberized Internet Negotiation of Keys (`kink`) reverse decompiler.
//!
//! Standard: RFC 4430.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;

/// Attempts to dissect a `kink` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_kink(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let msgtype = *payload.first()?;
    let version = *payload.get(1)? >> 4;
    if version != 1 {
        return None;
    }
    let total = usize::from(c_be_u16(payload, 2)?);
    if total < 16 || total > payload.len() {
        return None;
    }
    let doi = c_be_u32(payload, 4)?;
    let xid = c_be_u32(payload, 8)?;
    let nextpayload = *payload.get(12)?;
    let ackreq = (*payload.get(13)? & 0x80) != 0;

    let mut tokens = String::from("kink");
    match msgtype {
        1 => {}
        2 => push_flag_if(&mut tokens, "delete", true),
        3 => push_flag_if(&mut tokens, "reply", true),
        4 => push_flag_if(&mut tokens, "getsym", true),
        5 => push_flag_if(&mut tokens, "ackmsg", true),
        6 => push_flag_if(&mut tokens, "status", true),
        other => push_if(&mut tokens, "msgtype", other, 1),
    }
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "doi", doi, 1);
    push_if(&mut tokens, "xid", xid, 1);
    push_if(&mut tokens, "nextpayload", nextpayload, 0);
    push_flag_if(&mut tokens, "ackreq", ackreq);
    Some(ProtocolDissection {
        protocol: Protocol::Kink,
        tokens,
        residual_payload: payload.get(16..total)?.to_vec(),
        explicit_transport: None,
    })
}
