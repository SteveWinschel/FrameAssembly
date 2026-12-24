//! 3GPP2 A21 Interface (`a21`) reverse decompiler.
//!
//! Standard: 3GPP2 A.S0008.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use core::fmt::Write as _;

/// Attempts to dissect a `a21` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_a21(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 7 || payload.get(1..3) != Some(&[0x00, 0x04]) {
        return None;
    }
    let msgtype = *payload.first()?;
    let corrid = c_be_u32(payload, 3)?;
    let mut tokens = String::from("a21");
    match msgtype {
        0x02 => {}
        0x01 => push_flag_if(&mut tokens, "airlink", true),
        0x03 => push_flag_if(&mut tokens, "eventnotif", true),
        other => push_if(&mut tokens, "msgtype", other, 0x02),
    }
    push_if(&mut tokens, "corrid", corrid, 1);

    let mut pos = 7usize;
    while pos + 2 <= payload.len() {
        let ie = *payload.get(pos)?;
        let len = usize::from(*payload.get(pos + 1)?);
        let Some(val) = payload.get(pos + 2..pos + 2 + len) else {
            break;
        };
        match ie {
            0x01 => push_bytes_if(&mut tokens, "mnid", val, &[]),
            0x02 if len == 1 => {
                let v = *val.first()?;
                let _ = write!(tokens, " cause {v}");
            }
            0x03 if len == 1 => {
                let v = *val.first()?;
                let _ = write!(tokens, " eventid {v}");
            }
            0x04 => push_bytes_if(&mut tokens, "sectorid", val, &[]),
            0x05 if len == 2 => {
                let v = c_be_u16(val, 0)?;
                let _ = write!(tokens, " pilotpn {v}");
            }
            0x06 if len == 2 => {
                let v = c_be_u16(val, 0)?;
                let _ = write!(tokens, " serviceopt {v}");
            }
            _ => break,
        }
        pos += 2 + len;
    }
    push_bytes_if(&mut tokens, "ies", payload.get(pos..)?, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::A21,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}
