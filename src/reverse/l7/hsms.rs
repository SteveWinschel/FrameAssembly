//! SEMI E37 HSMS (`hsms`) reverse decompiler.
//!
//! Standard: SEMI E37 (High-Speed SECS Message Services, TCP 5000).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};

/// Attempts to dissect an `hsms` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hsms(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 14 {
        return None;
    }
    let msg_len = usize::try_from(c_be_u32(payload, 0)?).ok()?;
    let end = 4usize.checked_add(msg_len)?;
    if msg_len < 10 || end > payload.len() {
        return None;
    }
    let sessionid = c_be_u16(payload, 4)?;
    let b6 = *payload.get(6)?;
    let wbit = (b6 & 0x80) != 0;
    let streamnum = b6 & 0x7F;
    let function = *payload.get(7)?;
    let ptype = *payload.get(8)?;
    let stype = *payload.get(9)?;
    if stype > 9 {
        return None;
    }
    let systembytes = c_be_u32(payload, 10)?;

    let mut out = String::from("hsms");
    if sessionid != 0 {
        let _ = write!(out, " sessionid {sessionid}");
    }
    push_bool_if(&mut out, "wbit", wbit, false);
    if streamnum != 0 {
        let _ = write!(out, " streamnum {streamnum}");
    }
    if function != 0 {
        let _ = write!(out, " function {function}");
    }
    if ptype != 0 {
        let _ = write!(out, " ptype {ptype}");
    }
    if stype != 5 {
        let _ = write!(out, " stype {stype}");
    }
    if systembytes != 1 {
        let _ = write!(out, " systembytes {systembytes}");
    }
    push_bytes_if(&mut out, "secsdata", payload.get(14..end)?, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Hsms,
        tokens: out,
        residual_payload: payload.get(end..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
