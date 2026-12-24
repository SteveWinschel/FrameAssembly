//! Service Area Broadcast Protocol (`sabp`) reverse decompiler.
//!
//! Standard: 3GPP TS 25.419.

use crate::ast::Protocol;
use crate::reverse::carriers::{push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;

/// Default APER open-type ProtocolIE container bytes.
const DEFAULT_IE: &[u8] = &[];

/// Attempts to dissect a `sabp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sabp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let b0 = *payload.first()?;
    if (b0 & 0x1F) != 0 {
        return None;
    }
    let choice = b0 >> 5;
    if choice > 2 {
        return None;
    }
    let proccode = *payload.get(1)?;
    let b2 = *payload.get(2)?;
    if (b2 & 0x3F) != 0 {
        return None;
    }
    let crit = b2 >> 6;
    if crit > 2 {
        return None;
    }
    let l0 = *payload.get(3)?;
    let (ie_len, hdr_len) = if l0 < 0x80 {
        (usize::from(l0), 4usize)
    } else if l0 < 0xC0 {
        let l1 = *payload.get(4)?;
        (((usize::from(l0 & 0x3F)) << 8) | usize::from(l1), 5usize)
    } else {
        return None;
    };
    let ie_end = hdr_len.checked_add(ie_len)?;
    let ie_bytes = payload.get(hdr_len..ie_end)?;

    let mut tokens = String::from("sabp");
    match choice {
        1 => push_flag_if(&mut tokens, "success", true),
        2 => push_flag_if(&mut tokens, "unsuccess", true),
        _ => {}
    }
    if proccode != 0 {
        match proccode {
            1 => push_flag_if(&mut tokens, "kill", true),
            2 => push_flag_if(&mut tokens, "loadstatus", true),
            3 => push_flag_if(&mut tokens, "msgstatus", true),
            4 => push_flag_if(&mut tokens, "reset", true),
            5 => push_flag_if(&mut tokens, "restart", true),
            6 => push_flag_if(&mut tokens, "failure", true),
            7 => push_flag_if(&mut tokens, "errorind", true),
            _ => push_if(&mut tokens, "proccode", proccode, 0),
        }
    }
    match crit {
        1 => push_str_if(&mut tokens, "criticality", "ignore", "reject"),
        2 => push_str_if(&mut tokens, "criticality", "notify", "reject"),
        _ => {}
    }
    push_bytes_if(&mut tokens, "iebytes", ie_bytes, DEFAULT_IE);

    Some(ProtocolDissection {
        protocol: Protocol::Sabp,
        tokens,
        residual_payload: payload.get(ie_end..)?.to_vec(),
        explicit_transport: None,
    })
}
