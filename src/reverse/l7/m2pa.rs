//! MTP2 Peer-to-Peer Adaptation Layer (`m2pa`) reverse decompiler.
//!
//! Standard: RFC 4165.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;

/// Attempts to dissect a `m2pa` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_m2pa(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let version = *payload.first()?;
    if *payload.get(1)? != 0 || *payload.get(2)? != 0x0b {
        return None;
    }
    let msgtype = *payload.get(3)?;
    let msg_len = usize::try_from(c_be_u32(payload, 4)?).ok()?;
    if msg_len < 16 || msg_len > payload.len() {
        return None;
    }
    let bsn = c_be_u32(payload, 8)? & 0x00FF_FFFF;
    let fsn = c_be_u32(payload, 12)? & 0x00FF_FFFF;

    let mut tokens = String::from("m2pa");
    let resid_start = if msgtype == 1 {
        if msg_len < 17 {
            return None;
        }
        let prio = *payload.get(16)? & 0x03;
        push_flag_if(&mut tokens, "userdata", true);
        push_if(&mut tokens, "priority", prio, 0);
        17usize
    } else if msgtype == 2 {
        if msg_len < 20 {
            return None;
        }
        let state = c_be_u32(payload, 16)?;
        match state {
            1 => push_flag_if(&mut tokens, "alignment", true),
            2 => push_flag_if(&mut tokens, "provingnormal", true),
            3 => push_flag_if(&mut tokens, "provingemergency", true),
            4 => {}
            5 => push_flag_if(&mut tokens, "procoutage", true),
            6 => push_flag_if(&mut tokens, "procrecovered", true),
            7 => push_flag_if(&mut tokens, "busy", true),
            9 => push_flag_if(&mut tokens, "oos", true),
            other => push_if(&mut tokens, "statuscode", other, 4),
        }
        20usize
    } else {
        return None;
    };
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "bsn", bsn, 0x00FF_FFFF);
    push_if(&mut tokens, "fsn", fsn, 0x00FF_FFFF);

    Some(ProtocolDissection {
        protocol: Protocol::M2pa,
        tokens,
        residual_payload: payload.get(resid_start..)?.to_vec(),
        explicit_transport: None,
    })
}
