//! Java Debug Wire Protocol (`jdwp`) reverse decompiler.
//!
//! Standard: Oracle JDWP Spec.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use alloc::vec::Vec;

/// Attempts to dissect a `jdwp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_jdwp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.starts_with(b"JDWP-Handshake") {
        return Some(ProtocolDissection {
            protocol: Protocol::Jdwp,
            tokens: String::from("jdwp"),
            residual_payload: payload.get(14..)?.to_vec(),
            explicit_transport: None,
        });
    }
    if payload.len() < 11 {
        return None;
    }
    let total = usize::try_from(c_be_u32(payload, 0)?).ok()?;
    if total < 11 || total > payload.len() {
        return None;
    }
    let id = c_be_u32(payload, 4)?;
    let flags = *payload.get(8)?;
    let mut tokens = String::from("jdwp");
    if (flags & 0x80) != 0 {
        let errcode = c_be_u16(payload, 9)?;
        push_flag_if(&mut tokens, "replypkt", true);
        push_if(&mut tokens, "errcode", errcode, 0);
        push_if(&mut tokens, "flags", flags & !0x80, 0);
    } else {
        let cmdset = *payload.get(9)?;
        let cmd = *payload.get(10)?;
        push_flag_if(&mut tokens, "cmdpkt", true);
        push_if(&mut tokens, "flags", flags, 0);
        push_if(&mut tokens, "cmdset", cmdset, 1);
        push_if(&mut tokens, "cmd", cmd, 1);
    }
    push_if(&mut tokens, "id", id, 1);
    push_bytes_if(&mut tokens, "data", payload.get(11..total)?, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Jdwp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
