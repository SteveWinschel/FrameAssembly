//! Synergy / Barrier KVM Sharing Protocol (`synergy`) reverse decompiler.
//!
//! Standard: Synergy / Barrier TCP Protocol (TCP 24800).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `synergy` TCP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_synergy(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let msg_len = usize::try_from(c_be_u32(payload, 0)?).ok()?;
    let end = 4usize.checked_add(msg_len)?;
    if msg_len < 4 || end > payload.len() {
        return None;
    }
    let body = payload.get(4..end)?;
    let tag = body.get(..4)?;

    let mut tokens = String::from("synergy");
    match tag {
        b"Syne" | b"Barr" if body.starts_with(b"Synergy") && body.len() >= 11 => {
            let maj = c_be_u16(body, 7)?;
            let min = c_be_u16(body, 9)?;
            push_if(&mut tokens, "majorver", maj, 1);
            push_if(&mut tokens, "minorver", min, 6);
            if body.len() >= 15 {
                let nlen = usize::try_from(c_be_u32(body, 11)?).ok()?;
                let n_end = 15usize.checked_add(nlen)?;
                let name = core::str::from_utf8(body.get(15..n_end)?).ok()?;
                push_str_if(&mut tokens, "clientname", name, "");
            }
        }
        b"CNOP" => push_str_if(&mut tokens, "cmd", "noop", "hello"),
        b"CALV" => push_str_if(&mut tokens, "cmd", "calv", "hello"),
        b"CBYE" => push_str_if(&mut tokens, "cmd", "cbye", "hello"),
        b"COUT" => push_str_if(&mut tokens, "cmd", "cout", "hello"),
        b"QINF" => push_str_if(&mut tokens, "cmd", "qinf", "hello"),
        b"CINN" if body.len() >= 14 => {
            push_str_if(&mut tokens, "cmd", "cinn", "hello");
            push_if(&mut tokens, "xpos", c_be_u16(body, 4)? as i16, 0);
            push_if(&mut tokens, "ypos", c_be_u16(body, 6)? as i16, 0);
            push_if(&mut tokens, "keymask", c_be_u16(body, 12)?, 0);
        }
        b"DKDN" if body.len() >= 8 => {
            push_str_if(&mut tokens, "cmd", "dkdn", "hello");
            push_if(&mut tokens, "keyid", c_be_u16(body, 4)?, 0);
            push_if(&mut tokens, "keymask", c_be_u16(body, 6)?, 0);
        }
        b"DKUP" if body.len() >= 8 => {
            push_str_if(&mut tokens, "cmd", "dkup", "hello");
            push_if(&mut tokens, "keyid", c_be_u16(body, 4)?, 0);
            push_if(&mut tokens, "keymask", c_be_u16(body, 6)?, 0);
        }
        b"DMMV" if body.len() >= 8 => {
            push_str_if(&mut tokens, "cmd", "dmmv", "hello");
            push_if(&mut tokens, "xpos", c_be_u16(body, 4)? as i16, 0);
            push_if(&mut tokens, "ypos", c_be_u16(body, 6)? as i16, 0);
        }
        b"DMDN" if body.len() >= 5 => {
            push_str_if(&mut tokens, "cmd", "dmdn", "hello");
            push_if(&mut tokens, "button", *body.get(4)?, 1);
        }
        b"DMUP" if body.len() >= 5 => {
            push_str_if(&mut tokens, "cmd", "dmup", "hello");
            push_if(&mut tokens, "button", *body.get(4)?, 1);
        }
        b"CCLP" => push_str_if(&mut tokens, "cmd", "cclp", "hello"),
        b"DCLP" if body.len() >= 14 => {
            push_str_if(&mut tokens, "cmd", "dclp", "hello");
            let clen = usize::try_from(c_be_u32(body, 10)?).ok()?;
            let c_end = 14usize.checked_add(clen)?;
            let clip = core::str::from_utf8(body.get(14..c_end)?).ok()?;
            push_str_if(&mut tokens, "clipdata", clip, "");
        }
        b"DINF" if body.len() >= 18 => {
            push_str_if(&mut tokens, "cmd", "dinf", "hello");
            push_if(&mut tokens, "xpos", c_be_u16(body, 4)? as i16, 0);
            push_if(&mut tokens, "ypos", c_be_u16(body, 6)? as i16, 0);
            push_if(&mut tokens, "width", c_be_u16(body, 8)?, 1920);
            push_if(&mut tokens, "height", c_be_u16(body, 10)?, 1080);
        }
        _ => return None,
    }

    Some(ProtocolDissection {
        protocol: Protocol::Synergy,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
