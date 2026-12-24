//! World of Warcraft Auth Protocol (`wow`) reverse decompiler.
//!
//! Standard: Blizzard WoW Auth/Grunt TCP 3724 (Wireshark packet-wow.c).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `wow` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wow(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5 {
        return None;
    }
    let cmd = *payload.first()?;
    if cmd != 0x01 && cmd != 0x10 {
        return None;
    }
    let unknown = c_le_u32(payload, 1)?;
    let data = payload.get(5..)?;

    let mut tokens = String::from("wow");
    push_if(&mut tokens, "cmd", cmd, 0x10);
    push_if(&mut tokens, "unknown", unknown, 0);
    push_bytes_if(&mut tokens, "data", data, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Wow,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
