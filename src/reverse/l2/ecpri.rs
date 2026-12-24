//! evolved Common Public Radio Interface (`ecpri`) reverse decompiler.
//!
//! Standard: eCPRI v2.0.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u64, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;

/// Attempts to dissect a `ecpri` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ecpri(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let b0 = *payload.first()?;
    let revision = b0 >> 4;
    let concat = (b0 & 0x01) != 0;
    let msgtype = *payload.get(1)?;
    let psize = usize::from(c_be_u16(payload, 2)?);
    let end = 4usize.checked_add(psize)?;
    if end > payload.len() {
        return None;
    }
    let mut tokens = String::from("ecpri");
    match msgtype {
        0x00 => push_flag_if(&mut tokens, "iqdata", true),
        0x01 => push_flag_if(&mut tokens, "bitseq", true),
        0x02 => push_flag_if(&mut tokens, "rtctrl", true),
        0x03 => push_flag_if(&mut tokens, "genxfer", true),
        0x04 => push_flag_if(&mut tokens, "rmemaccess", true),
        0x05 => {}
        0x06 => push_flag_if(&mut tokens, "remotereset", true),
        0x07 => push_flag_if(&mut tokens, "eventind", true),
        other => push_if(&mut tokens, "msgtype", other, 0x05),
    }
    push_if(&mut tokens, "revision", revision, 1);
    push_flag_if(&mut tokens, "concat", concat);
    let resid_start = if msgtype == 0x05 && end >= 24 {
        let measid = *payload.get(4)?;
        let actiontype = *payload.get(5)?;
        let compvalue = c_be_u64(payload, 16)?;
        push_if(&mut tokens, "measid", measid, 0x11);
        push_if(&mut tokens, "actiontype", actiontype, 0);
        push_if(&mut tokens, "compvalue", compvalue, 0);
        24usize
    } else if msgtype == 0x06 && end >= 8 {
        let resetid = c_be_u16(payload, 4)?;
        push_if(&mut tokens, "resetid", resetid, 1);
        8usize
    } else if end >= 8 {
        8usize
    } else {
        4usize
    };
    Some(ProtocolDissection {
        protocol: Protocol::Ecpri,
        tokens,
        residual_payload: payload.get(resid_start..end)?.to_vec(),
        explicit_transport: None,
    })
}
