//! Xyplex Terminal Server Protocol (`xyplex`) reverse decompiler.
//!
//! Standard: Xyplex UDP 173 (Wireshark packet-xyplex.c).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default 6-byte zero Xyplex payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 6];

/// Attempts to dissect a `xyplex` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_xyplex(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 10 {
        return None;
    }
    let msg_type = *payload.first()?;
    let pad = *payload.get(1)?;
    let serverport = c_be_u16(payload, 2)?;
    let returnport = c_be_u16(payload, 4)?;
    let reserved = c_be_u16(payload, 6)?;
    let reply = c_be_u16(payload, 8)?;
    let data = payload.get(10..)?;

    let mut tokens = String::from("xyplex");
    push_if(&mut tokens, "type", msg_type, 1);
    push_if(&mut tokens, "pad", pad, 0);
    push_if(&mut tokens, "serverport", serverport, 1);
    push_if(&mut tokens, "returnport", returnport, 0);
    push_if(&mut tokens, "reserved", reserved, 0);
    push_if(&mut tokens, "reply", reply, 0);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Xyplex,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
