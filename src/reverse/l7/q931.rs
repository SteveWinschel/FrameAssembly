//! ITU-T Q.931 ISDN Call Control (`q931`) reverse decompiler.
//!
//! Standard: ITU-T Q.931 / IANA SCTP PPID 13.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// Attempts to dissect a `q931` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_q931(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let pd = *payload.first()?;
    let crlen = *payload.get(1)?;
    let (crflag, callref, msg_off) = match crlen {
        1 => {
            let b = *payload.get(2)?;
            ((b & 0x80) != 0, u16::from(b & 0x7F), 3usize)
        }
        2 => {
            let w = c_be_u16(payload, 2)?;
            ((w & 0x8000) != 0, w & 0x7FFF, 4usize)
        }
        _ => return None,
    };
    let msgtype = *payload.get(msg_off)?;
    let mut tokens = String::from("q931");
    push_if(&mut tokens, "pd", pd, 8);
    push_if(&mut tokens, "callref", callref, 1);
    push_flag_if(&mut tokens, "crflag", crflag);
    match msgtype {
        0x4D => {}
        0x01 => push_flag_if(&mut tokens, "alerting", true),
        0x02 => push_flag_if(&mut tokens, "callproc", true),
        0x05 => push_flag_if(&mut tokens, "setup", true),
        0x07 => push_flag_if(&mut tokens, "connect", true),
        0x45 => push_flag_if(&mut tokens, "disconnect", true),
        0x5A => push_flag_if(&mut tokens, "relcomp", true),
        other => push_if(&mut tokens, "msgtype", other, 0x4D),
    }
    let mut pos = msg_off + 1;
    if payload.get(pos..pos + 3) == Some(&[0x08, 0x02, 0x80])
        && let Some(&cb) = payload.get(pos + 3)
    {
        let cause = cb & 0x7F;
        let _ = write!(tokens, " cause {cause}");
        pos += 4;
    }
    push_bytes_if(&mut tokens, "ies", payload.get(pos..)?, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Q931,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
