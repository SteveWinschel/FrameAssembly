//! SAP Network Interface (SAP NI) (`sapni`) reverse decompiler.
//!
//! Standard: SAP Network Interface (NI) Framing Protocol.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bool_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `sapni` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sapni(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let ni_len = usize::try_from(c_be_u32(payload, 0)?).ok()?;
    let end = 4usize.checked_add(ni_len)?;
    let body = payload.get(4..end)?;

    let mut tokens = String::from("sapni");
    if ni_len == 0 {
        push_if(&mut tokens, "length", 0u32, 8);
    } else if body.starts_with(b"NI_ROUTE\0") {
        let rest = body.get(9..)?;
        if rest.len() < 9 {
            return None;
        }
        let niversion = *rest.first()?;
        let routever = *rest.get(1)?;
        let entries = *rest.get(2)?;
        let talkmode = *rest.get(3)?;
        let restnodes = *rest.get(4)?;
        let routeoffset = c_be_u32(rest, 5)?;
        let tail = rest.get(9..)?;
        let (text_bytes, nulterm) = match tail.last() {
            Some(&0) => (tail.get(..tail.len() - 1)?, true),
            _ => (tail, true),
        };
        let msgtext = core::str::from_utf8(text_bytes).ok()?;
        push_str_if(&mut tokens, "cmd", "route", "ping");
        push_if(&mut tokens, "niversion", niversion, 40);
        push_if(&mut tokens, "routever", routever, 2);
        push_if(&mut tokens, "entries", entries, 0);
        push_if(&mut tokens, "talkmode", talkmode, 0);
        push_if(&mut tokens, "restnodes", restnodes, 0);
        push_if(&mut tokens, "routeoffset", routeoffset, 0);
        if !msgtext.is_empty() {
            push_str_if(&mut tokens, "msgtext", msgtext, "NI_PING");
        }
        push_bool_if(&mut tokens, "nulterm", nulterm, true);
    } else if body.starts_with(b"NI_RTERR\0") {
        let rest = body.get(9..)?;
        if rest.len() < 4 {
            return None;
        }
        let errcode = c_be_u32(rest, 0)? as i32;
        let tail = rest.get(4..)?;
        let (text_bytes, nulterm) = match tail.last() {
            Some(&0) => (tail.get(..tail.len() - 1)?, true),
            _ => (tail, true),
        };
        let msgtext = core::str::from_utf8(text_bytes).ok()?;
        push_str_if(&mut tokens, "cmd", "error", "ping");
        push_if(&mut tokens, "errcode", errcode, 0);
        if !msgtext.is_empty() {
            push_str_if(&mut tokens, "msgtext", msgtext, "NI_PING");
        }
        push_bool_if(&mut tokens, "nulterm", nulterm, true);
    } else if body.starts_with(b"NI_RAW\0") {
        let tail = body.get(7..)?;
        let (text_bytes, nulterm) = match tail.last() {
            Some(&0) if !tail.is_empty() => (tail.get(..tail.len() - 1)?, true),
            _ if tail.is_empty() => (tail, true),
            _ => (tail, false),
        };
        let msgtext = core::str::from_utf8(text_bytes).ok()?;
        push_str_if(&mut tokens, "cmd", "raw", "ping");
        if !msgtext.is_empty() {
            push_str_if(&mut tokens, "msgtext", msgtext, "NI_PING");
        }
        push_bool_if(&mut tokens, "nulterm", nulterm, true);
    } else if body.starts_with(b"NI_PING") || body.starts_with(b"NI_PONG") {
        let is_pong = body.starts_with(b"NI_PONG");
        let trimmed = match body.iter().rposition(|&b| b != 0) {
            Some(idx) => body.get(..=idx)?,
            None => &[],
        };
        let nulterm = body.get(trimmed.len()) == Some(&0);
        let msgtext = core::str::from_utf8(trimmed).ok()?;
        if is_pong {
            push_str_if(&mut tokens, "cmd", "pong", "ping");
            push_str_if(&mut tokens, "msgtext", msgtext, "NI_PONG");
        } else {
            push_str_if(&mut tokens, "msgtext", msgtext, "NI_PING");
        }
        push_bool_if(&mut tokens, "nulterm", nulterm, true);
        let natural_len = trimmed.len().saturating_add(usize::from(nulterm));
        if ni_len > natural_len {
            push_if(&mut tokens, "length", ni_len as u32, 8);
        }
    } else if let Some(last_nz) = body.iter().rposition(|&b| b != 0)
        && let Some(trimmed) = body.get(..=last_nz)
        && trimmed.len() >= 3
        && trimmed.iter().all(|&b| (0x20..=0x7e).contains(&b))
    {
        let nulterm = body.get(trimmed.len()) == Some(&0);
        let msgtext = core::str::from_utf8(trimmed).ok()?;
        push_str_if(&mut tokens, "msgtext", msgtext, "NI_PING");
        push_bool_if(&mut tokens, "nulterm", nulterm, true);
        let natural_len = trimmed.len().saturating_add(usize::from(nulterm));
        if ni_len > natural_len {
            push_if(&mut tokens, "length", ni_len as u32, 8);
        }
    } else {
        return None;
    }

    Some(ProtocolDissection {
        protocol: Protocol::Sapni,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
