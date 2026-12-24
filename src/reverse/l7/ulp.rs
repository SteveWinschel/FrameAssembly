//! OMA SUPL UserPlane Location (`ulp`) reverse decompiler.
//!
//! Standard: OMA SUPL v2.0 (ULP).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `ulp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ulp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let total = usize::from(c_be_u16(payload, 0)?);
    if total < 12 || total > payload.len() {
        return None;
    }
    let major = *payload.get(2)?;
    let minor = *payload.get(3)?;
    let servind = *payload.get(4)?;
    let sessionid = c_be_u16(payload, 5)?;
    let choice = *payload.get(7)?;
    let mut tokens = String::from("ulp");
    push_if(&mut tokens, "major", major, 2);
    push_if(&mut tokens, "minor", minor, 0);
    push_if(&mut tokens, "servind", servind, 0);
    push_if(&mut tokens, "sessionid", sessionid, 0);
    match choice {
        0 => {}
        1 => push_flag_if(&mut tokens, "suplstart", true),
        2 => push_flag_if(&mut tokens, "suplresp", true),
        3 => push_flag_if(&mut tokens, "suplposinit", true),
        4 => push_flag_if(&mut tokens, "suplpos", true),
        5 => push_flag_if(&mut tokens, "suplend", true),
        _ => return None,
    }
    let mut pos = 12usize;
    while pos + 2 <= total {
        let tag = *payload.get(pos)?;
        let len = usize::from(*payload.get(pos + 1)?);
        let Some(raw) = payload.get(pos + 2..pos + 2 + len) else {
            break;
        };
        let Ok(s) = core::str::from_utf8(raw) else {
            break;
        };
        match tag {
            0x01 => push_str_if(&mut tokens, "msisdn", s, "\0"),
            0x02 => push_str_if(&mut tokens, "imsi", s, "\0"),
            _ => break,
        }
        pos += 2 + len;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Ulp,
        tokens,
        residual_payload: payload.get(pos..total)?.to_vec(),
        explicit_transport: None,
    })
}
