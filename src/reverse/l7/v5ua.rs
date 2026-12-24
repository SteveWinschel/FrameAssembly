//! V5.2-User Adaptation Layer (`v5ua`) reverse decompiler.
//!
//! Standard: RFC 3807.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;
use core::fmt::Write as _;

/// Attempts to dissect a `v5ua` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_v5ua(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let version = *payload.first()?;
    let spare = *payload.get(1)?;
    let msgclass = *payload.get(2)?;
    let msgtype = *payload.get(3)?;
    let msg_len = usize::try_from(c_be_u32(payload, 4)?).ok()?;
    if msg_len < 8 || msg_len > payload.len() {
        return None;
    }

    let mut pos = 8usize;
    let mut iid: Option<u32> = None;
    let mut efaddr: Option<u16> = None;
    let mut aspid: Option<u32> = None;
    let mut infostr: Option<&str> = None;
    while pos + 4 <= msg_len {
        let tag = c_be_u16(payload, pos)?;
        let tlen = usize::from(c_be_u16(payload, pos + 2)?);
        if tlen < 4 || pos + tlen > msg_len {
            break;
        }
        let padded = (tlen + 3) & !3;
        if pos + padded > msg_len {
            break;
        }
        let val = payload.get(pos + 4..pos + tlen)?;
        match tag {
            0x0001 if tlen == 8 => {
                iid = c_be_u32(val, 0);
            }
            0x0081 if tlen == 8 => {
                efaddr = c_be_u16(val, 0);
            }
            0x0011 if tlen == 8 => {
                aspid = c_be_u32(val, 0);
            }
            0x0004 => {
                let Ok(s) = core::str::from_utf8(val) else {
                    break;
                };
                infostr = Some(s);
            }
            _ => break,
        }
        pos += padded;
    }

    let mut tokens = String::from("v5ua");
    match (msgclass, msgtype) {
        (3, 1) => {}
        (3, 2) => push_flag_if(&mut tokens, "aspdown", true),
        (3, 3) => push_flag_if(&mut tokens, "beat", true),
        (3, 4) => push_flag_if(&mut tokens, "aspupack", true),
        (3, 5) => push_flag_if(&mut tokens, "aspdownack", true),
        (3, 6) => push_flag_if(&mut tokens, "beatack", true),
        (4, 1) => push_flag_if(&mut tokens, "aspactive", true),
        (4, 3) => push_flag_if(&mut tokens, "aspactiveack", true),
        _ => {
            push_if(&mut tokens, "msgclass", msgclass, 3);
            push_if(&mut tokens, "msgtype", msgtype, 1);
        }
    }
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "spare", spare, 0);
    if let Some(v) = iid {
        let _ = write!(tokens, " iid {v}");
    }
    if let Some(v) = efaddr {
        let _ = write!(tokens, " efaddr {v}");
    }
    if let Some(v) = aspid {
        let _ = write!(tokens, " aspid {v}");
    }
    if let Some(s) = infostr {
        push_str_if(&mut tokens, "infostr", s, "\0");
    }

    Some(ProtocolDissection {
        protocol: Protocol::V5ua,
        tokens,
        residual_payload: payload.get(pos..)?.to_vec(),
        explicit_transport: None,
    })
}
