//! WebRTC Data Channel Establishment (`rtcdc`) reverse decompiler.
//!
//! Standard: RFC 8832.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `rtcdc` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rtcdc(payload: &[u8]) -> Option<ProtocolDissection> {
    let msgtype = *payload.first()?;
    let mut tokens = String::from("rtcdc");
    if msgtype == 2 {
        push_flag_if(&mut tokens, "openack", true);
        return Some(ProtocolDissection {
            protocol: Protocol::Rtcdc,
            tokens,
            residual_payload: payload.get(1..)?.to_vec(),
            explicit_transport: None,
        });
    }
    if msgtype != 3 || payload.len() < 12 {
        return None;
    }
    let raw_ct = *payload.get(1)?;
    let unordered = (raw_ct & 0x80) != 0;
    let chantype = raw_ct & !0x80;
    let priority = c_be_u16(payload, 2)?;
    let reliability = c_be_u32(payload, 4)?;
    let llen = usize::from(c_be_u16(payload, 8)?);
    let slen = usize::from(c_be_u16(payload, 10)?);
    let l_end = 12usize.checked_add(llen)?;
    let s_end = l_end.checked_add(slen)?;
    let label = core::str::from_utf8(payload.get(12..l_end)?).ok()?;
    let subproto = core::str::from_utf8(payload.get(l_end..s_end)?).ok()?;

    push_flag_if(&mut tokens, "unordered", unordered);
    push_if(&mut tokens, "chantype", chantype, 0);
    push_if(&mut tokens, "priority", priority, 0);
    push_if(&mut tokens, "reliability", reliability, 0);
    push_str_if(&mut tokens, "label", label, "test");
    push_str_if(&mut tokens, "subproto", subproto, "");
    Some(ProtocolDissection {
        protocol: Protocol::Rtcdc,
        tokens,
        residual_payload: payload.get(s_end..)?.to_vec(),
        explicit_transport: None,
    })
}
