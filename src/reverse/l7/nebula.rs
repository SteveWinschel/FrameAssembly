//! Slack Nebula Overlay Protocol (`nebula`) reverse decompiler.
//!
//! Standard: Slack Nebula Open-Source Spec (<https://github.com/slackhq/nebula/blob/master/header/header.go>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, c_be_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default Nebula encrypted/handshake body (4 zero bytes).
const DEFAULT_DATA: &[u8] = &[0u8; 4];

/// Attempts to dissect a `nebula` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nebula(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let b0 = *payload.first()?;
    let nebver = b0 >> 4;
    if nebver != 1 {
        return None;
    }
    let msgtype = b0 & 0x0F;
    let subtype = *payload.get(1)?;
    let remoteidx = c_be_u32(payload, 4)?;
    let msgcounter = c_be_u64(payload, 8)?;
    let body = payload.get(16..)?;

    let mut tokens = String::from("nebula");
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_if(&mut tokens, "subtype", subtype, 0);
    push_if(&mut tokens, "remoteidx", remoteidx, 1);
    push_if(&mut tokens, "msgcounter", msgcounter, 1);
    push_bytes_if(&mut tokens, "body", body, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Nebula,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
