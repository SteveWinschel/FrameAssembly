//! kNet Realtime Networking (`knet`) reverse decompiler.
//!
//! Standard: kNet Specification.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use alloc::vec::Vec;

/// Attempts to dissect a `knet` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_knet(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    if payload.len() < 10 && payload.get(..6) == Some(&[0; 6]) {
        return Some(ProtocolDissection {
            protocol: Protocol::Knet,
            tokens: String::from("knet"),
            residual_payload: payload.get(6..)?.to_vec(),
            explicit_transport: None,
        });
    }
    if payload.len() < 10 {
        return None;
    }
    let flags = *payload.first()?;
    let msg = *payload.get(1)?;
    if msg > 3 {
        if payload.get(..6) == Some(&[0; 6]) {
            return Some(ProtocolDissection {
                protocol: Protocol::Knet,
                tokens: String::from("knet"),
                residual_payload: payload.get(6..)?.to_vec(),
                explicit_transport: None,
            });
        }
        return None;
    }
    let pktid = c_be_u32(payload, 2)?;
    let msgid = c_be_u16(payload, 6)?;
    let contentid = c_be_u16(payload, 8)?;
    let mut tokens = String::from("knet");
    push_flag_if(&mut tokens, "inorder", (flags & 0x01) != 0);
    push_flag_if(&mut tokens, "reliable", (flags & 0x02) != 0);
    push_if(&mut tokens, "flags", flags & !0x03, 0);
    match msg {
        0 => {}
        1 => push_flag_if(&mut tokens, "ping", true),
        2 => push_flag_if(&mut tokens, "pong", true),
        3 => push_flag_if(&mut tokens, "disconnect", true),
        _ => return None,
    }
    push_if(&mut tokens, "pktid", pktid, 0);
    push_if(&mut tokens, "msgid", msgid, 0);
    push_if(&mut tokens, "contentid", contentid, 0);
    push_bytes_if(&mut tokens, "body", payload.get(10..)?, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Knet,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
