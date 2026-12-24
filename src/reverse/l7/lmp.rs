//! Link Management Protocol (`lmp`) reverse decompiler.
//!
//! Standard: RFC 4204.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;

/// Attempts to dissect a `lmp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lmp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let version = *payload.first()? >> 4;
    let flags = *payload.get(1)?;
    let msgtype = *payload.get(3)?;
    let total = usize::from(c_be_u16(payload, 4)?);
    if total < 20 || total > payload.len() || payload.get(8..12) != Some(&[0x00, 0x04, 0x00, 0x0c])
    {
        return None;
    }
    let txseq = c_be_u32(payload, 12)?;
    let rcvseq = c_be_u32(payload, 16)?;

    let mut tokens = String::from("lmp");
    match msgtype {
        7 => {}
        1 => push_flag_if(&mut tokens, "config", true),
        2 => push_flag_if(&mut tokens, "configack", true),
        3 => push_flag_if(&mut tokens, "confignack", true),
        5 => push_flag_if(&mut tokens, "beginverify", true),
        6 => push_flag_if(&mut tokens, "endverify", true),
        13 => push_flag_if(&mut tokens, "linksummary", true),
        other => push_if(&mut tokens, "msgtype", other, 7),
    }
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "txseq", txseq, 1);
    push_if(&mut tokens, "rcvseq", rcvseq, 1);
    Some(ProtocolDissection {
        protocol: Protocol::Lmp,
        tokens,
        residual_payload: payload.get(20..total)?.to_vec(),
        explicit_transport: None,
    })
}
