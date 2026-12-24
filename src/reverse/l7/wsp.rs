//! WAP Wireless Session Protocol (`wsp`) reverse decompiler.
//!
//! Standard: WAP-230-WSP.

use crate::ast::Protocol;
use crate::reverse::carriers::{push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// Attempts to dissect a `wsp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wsp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 2 {
        return None;
    }
    let tid = *payload.first()?;
    let pdutype = *payload.get(1)?;
    let mut tokens = String::from("wsp");
    push_if(&mut tokens, "tid", tid, 1);
    match pdutype {
        0x40 => {}
        0x60 => push_flag_if(&mut tokens, "post", true),
        0x04 => push_flag_if(&mut tokens, "reply", true),
        0x01 => push_flag_if(&mut tokens, "connect", true),
        0x02 => push_flag_if(&mut tokens, "connectreply", true),
        0x05 => push_flag_if(&mut tokens, "disconnect", true),
        0x06 => push_flag_if(&mut tokens, "push", true),
        other => push_if(&mut tokens, "pdutype", other, 0x40),
    }
    let mut pos = 2usize;
    match pdutype {
        0x40 | 0x60 => {
            let ulen = usize::from(*payload.get(pos)?);
            pos += 1;
            let uri = core::str::from_utf8(payload.get(pos..pos.checked_add(ulen)?)?).ok()?;
            pos += ulen;
            push_str_if(&mut tokens, "uri", uri, "/");
            if pdutype == 0x60 {
                let ct = *payload.get(pos)?;
                pos += 1;
                if ct != 0 {
                    let _ = write!(tokens, " contenttype {ct}");
                }
            }
        }
        0x04 => {
            let status = *payload.get(pos)?;
            let hlen = *payload.get(pos + 1)?;
            pos += 2;
            push_if(&mut tokens, "status", status, 0x20);
            if hlen == 1 {
                let ct = *payload.get(pos)?;
                pos += 1;
                let _ = write!(tokens, " contenttype {ct}");
            }
        }
        _ => {}
    }
    push_bytes_if(&mut tokens, "body", payload.get(pos..)?, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Wsp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
