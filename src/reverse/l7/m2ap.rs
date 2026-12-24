//! M2 Application Protocol (`m2ap`) reverse decompiler.
//!
//! Standard: 3GPP TS 36.443.

use crate::ast::Protocol;
use crate::reverse::carriers::{push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;

/// Default APER open-type ProtocolIE container bytes.
const DEFAULT_IE: &[u8] = &[];

/// Attempts to dissect a `m2ap` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_m2ap(payload: &[u8]) -> Option<ProtocolDissection> {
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

    let mut tokens = String::from("m2ap");
    match choice {
        1 => push_flag_if(&mut tokens, "success", true),
        2 => push_flag_if(&mut tokens, "unsuccess", true),
        _ => {}
    }
    if proccode != 0 {
        match proccode {
            1 => push_flag_if(&mut tokens, "sessionstop", true),
            2 => push_flag_if(&mut tokens, "schedinfo", true),
            3 => push_flag_if(&mut tokens, "errorind", true),
            4 => push_flag_if(&mut tokens, "reset", true),
            7 => push_flag_if(&mut tokens, "m2setup", true),
            8 => push_flag_if(&mut tokens, "enbupd", true),
            9 => push_flag_if(&mut tokens, "mceupd", true),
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
        protocol: Protocol::M2ap,
        tokens,
        residual_payload: payload.get(ie_end..)?.to_vec(),
        explicit_transport: None,
    })
}
