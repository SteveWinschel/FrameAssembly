//! RANAP User Adaptation (`rua`) reverse decompiler.
//!
//! Standard: 3GPP TS 25.468.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;
use core::fmt::Write as _;

/// Default APER open-type ProtocolIE container bytes.
const DEFAULT_IE: &[u8] = &[];

/// Attempts to dissect a `rua` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rua(payload: &[u8]) -> Option<ProtocolDissection> {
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

    let mut tokens = String::from("rua");
    match choice {
        1 => push_flag_if(&mut tokens, "success", true),
        2 => push_flag_if(&mut tokens, "unsuccess", true),
        _ => {}
    }
    if proccode != 1 {
        match proccode {
            2 => push_flag_if(&mut tokens, "directxfer", true),
            3 => push_flag_if(&mut tokens, "disconnect", true),
            4 => push_flag_if(&mut tokens, "connless", true),
            5 => push_flag_if(&mut tokens, "errorind", true),
            6 => push_flag_if(&mut tokens, "reset", true),
            _ => push_if(&mut tokens, "proccode", proccode, 1),
        }
    }
    match crit {
        1 => push_str_if(&mut tokens, "criticality", "ignore", "reject"),
        2 => push_str_if(&mut tokens, "criticality", "notify", "reject"),
        _ => {}
    }
    if !ie_bytes.is_empty() && ie_bytes != DEFAULT_IE {
        let mut decoded = false;
        if ie_bytes.len() >= 3 && ie_bytes.get(..2) == Some(&[0x00, 0x00]) {
            let count = usize::from(*ie_bytes.get(2)?);
            let mut p = 3usize;
            let mut ok = count > 0;
            let mut cndomain: Option<&str> = None;
            let mut contextid: Option<u32> = None;
            for _ in 0..count {
                let Some(id) = c_be_u16(ie_bytes, p) else {
                    ok = false;
                    break;
                };
                let Some(&crit_b) = ie_bytes.get(p + 2) else {
                    ok = false;
                    break;
                };
                let Some(&len_b) = ie_bytes.get(p + 3) else {
                    ok = false;
                    break;
                };
                if crit_b != 0x40 {
                    ok = false;
                    break;
                }
                let vlen = usize::from(len_b);
                let Some(v) = ie_bytes.get(p + 4..p + 4 + vlen) else {
                    ok = false;
                    break;
                };
                match id {
                    1 if v.len() == 1 && v.first() == Some(&1) => {
                        cndomain = Some("ps");
                    }
                    2 if v.len() == 3 => {
                        if let &[b0, b1, b2] = v {
                            contextid =
                                Some((u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2));
                        }
                    }
                    _ => {
                        ok = false;
                        break;
                    }
                }
                p += 4 + vlen;
            }
            if ok && p == ie_bytes.len() {
                if let Some(s) = cndomain {
                    push_str_if(&mut tokens, "cndomain", s, "cs");
                }
                if let Some(x) = contextid {
                    let _ = write!(tokens, " contextid {x}");
                }
                decoded = true;
            }
        }
        if !decoded {
            push_bytes_if(&mut tokens, "iebytes", ie_bytes, DEFAULT_IE);
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Rua,
        tokens,
        residual_payload: payload.get(ie_end..)?.to_vec(),
        explicit_transport: None,
    })
}
