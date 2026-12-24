//! WAP Wireless Transaction Protocol (`wtp`) reverse decompiler.
//!
//! Standard: WAP-224-WTP.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `wtp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wtp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let b0 = *payload.first()?;
    let con = (b0 & 0x80) != 0;
    let pdu = (b0 >> 3) & 0x0F;
    let gtr = (b0 & 0x04) != 0;
    let ttr = (b0 & 0x02) != 0;
    let rid = (b0 & 0x01) != 0;
    let tid = c_be_u16(payload, 1)? & 0x7FFF;

    let mut tokens = String::from("wtp");
    match pdu {
        1 => {}
        2 => push_flag_if(&mut tokens, "result", true),
        3 => push_flag_if(&mut tokens, "ackpdu", true),
        4 => push_flag_if(&mut tokens, "abort", true),
        _ => return None,
    }
    push_flag_if(&mut tokens, "continue", con);
    if pdu != 1 || !(gtr && ttr) {
        push_flag_if(&mut tokens, "gtr", gtr);
        push_flag_if(&mut tokens, "ttr", ttr);
    }
    push_flag_if(&mut tokens, "rid", rid);
    push_if(&mut tokens, "tid", tid, 1);

    let pos = if pdu == 1 {
        if payload.len() < 6 || payload.get(4) != Some(&0x40) {
            return None;
        }
        let tcl = *payload.get(3)?;
        let ulen = usize::from(*payload.get(5)?);
        let uri = core::str::from_utf8(payload.get(6..6usize.checked_add(ulen)?)?).ok()?;
        push_if(&mut tokens, "tcl", tcl, 0);
        push_str_if(&mut tokens, "wspuri", uri, "/");
        6 + ulen
    } else if pdu == 4 {
        let reason = *payload.get(3)?;
        push_if(&mut tokens, "abortreason", reason, 0);
        4
    } else {
        3
    };
    Some(ProtocolDissection {
        protocol: Protocol::Wtp,
        tokens,
        residual_payload: payload.get(pos..)?.to_vec(),
        explicit_transport: None,
    })
}
