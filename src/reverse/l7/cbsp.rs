//! Cell Broadcast Service Protocol (`cbsp`) reverse decompiler.
//!
//! Standard: 3GPP TS 48.049.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use core::fmt::Write as _;

/// Attempts to dissect a `cbsp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cbsp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let msgtype = *payload.first()?;
    let plen = (usize::from(*payload.get(1)?) << 16)
        | (usize::from(*payload.get(2)?) << 8)
        | usize::from(*payload.get(3)?);
    let end = 4usize.checked_add(plen)?;
    if end > payload.len() {
        return None;
    }
    let mut tokens = String::from("cbsp");
    match msgtype {
        0x11 => {}
        0x01 => push_flag_if(&mut tokens, "writereplace", true),
        0x04 => push_flag_if(&mut tokens, "kill", true),
        0x07 => push_flag_if(&mut tokens, "loadquery", true),
        0x0A => push_flag_if(&mut tokens, "msgstatus", true),
        0x0E => push_flag_if(&mut tokens, "restart", true),
        0x0F => push_flag_if(&mut tokens, "failure", true),
        0x10 => push_flag_if(&mut tokens, "reset", true),
        0x13 => push_flag_if(&mut tokens, "keepalive", true),
        0x14 => push_flag_if(&mut tokens, "keepalivecomp", true),
        other => push_if(&mut tokens, "msgtype", other, 0x11),
    }
    let mut pos = 4usize;
    while pos < end {
        let ie = *payload.get(pos)?;
        if ie == 0x01 && pos + 3 <= end {
            let id = c_be_u16(payload, pos + 1)?;
            let _ = write!(tokens, " msgid {id}");
            pos += 3;
        } else if ie == 0x02 && pos + 3 <= end {
            let sn = c_be_u16(payload, pos + 1)?;
            let _ = write!(tokens, " serialnum {sn}");
            pos += 3;
        } else if ie == 0x0B && pos + 2 <= end {
            let rp = *payload.get(pos + 1)?;
            let _ = write!(tokens, " repperiod {rp}");
            pos += 2;
        } else {
            break;
        }
    }
    Some(ProtocolDissection {
        protocol: Protocol::Cbsp,
        tokens,
        residual_payload: payload.get(pos..end)?.to_vec(),
        explicit_transport: None,
    })
}
