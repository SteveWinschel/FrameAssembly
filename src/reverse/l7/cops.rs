//! Common Open Policy Service (`cops`) reverse decompiler.
//!
//! Standard: RFC 2748.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;

/// Attempts to dissect a `cops` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cops(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let b0 = *payload.first()?;
    let version = b0 >> 4;
    let flags = b0 & 0x0F;
    let opcode = *payload.get(1)?;
    if version != 1 || !(1..=10).contains(&opcode) {
        return None;
    }
    let clienttype = c_be_u16(payload, 2)?;
    let msg_len = usize::try_from(c_be_u32(payload, 4)?).ok()?;
    if msg_len < 8 || msg_len > payload.len() {
        return None;
    }

    let mut tokens = String::from("cops");
    match opcode {
        9 => {}
        1 => push_flag_if(&mut tokens, "req", true),
        2 => push_flag_if(&mut tokens, "dec", true),
        3 => push_flag_if(&mut tokens, "rpt", true),
        4 => push_flag_if(&mut tokens, "drq", true),
        5 => push_flag_if(&mut tokens, "ssq", true),
        6 => push_flag_if(&mut tokens, "opn", true),
        7 => push_flag_if(&mut tokens, "cat", true),
        8 => push_flag_if(&mut tokens, "cc", true),
        10 => push_flag_if(&mut tokens, "ssc", true),
        _ => return None,
    }
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "clienttype", clienttype, 0);

    Some(ProtocolDissection {
        protocol: Protocol::Cops,
        tokens,
        residual_payload: payload.get(8..msg_len)?.to_vec(),
        explicit_transport: None,
    })
}
