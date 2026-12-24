//! Node B Application Part (`nbap`) reverse decompiler.
//!
//! Standard: 3GPP TS 25.433.

use crate::ast::Protocol;
use crate::reverse::carriers::{push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;

/// Default APER open-type ProtocolIE container bytes.
const DEFAULT_IE: &[u8] = &[0x00, 0x00, 0x01, 0x00, 0x77, 0x40, 0x01, 0x00];

/// Attempts to dissect a `nbap` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nbap(payload: &[u8]) -> Option<ProtocolDissection> {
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

    let mut tokens = String::from("nbap");
    match choice {
        1 => push_flag_if(&mut tokens, "success", true),
        2 => push_flag_if(&mut tokens, "unsuccess", true),
        _ => {}
    }
    if proccode != 19 {
        match proccode {
            2 => push_flag_if(&mut tokens, "audit", true),
            4 => push_flag_if(&mut tokens, "cellsetup", true),
            12 => push_flag_if(&mut tokens, "errorind", true),
            21 => push_flag_if(&mut tokens, "rlsetup", true),
            22 => push_flag_if(&mut tokens, "rlreconf", true),
            24 => push_flag_if(&mut tokens, "rldelete", true),
            29 => push_flag_if(&mut tokens, "resstatus", true),
            _ => push_if(&mut tokens, "proccode", proccode, 19),
        }
    }
    match crit {
        1 => push_str_if(&mut tokens, "criticality", "ignore", "reject"),
        2 => push_str_if(&mut tokens, "criticality", "notify", "reject"),
        _ => {}
    }
    push_bytes_if(&mut tokens, "iebytes", ie_bytes, DEFAULT_IE);

    Some(ProtocolDissection {
        protocol: Protocol::Nbap,
        tokens,
        residual_payload: payload.get(ie_end..)?.to_vec(),
        explicit_transport: None,
    })
}
