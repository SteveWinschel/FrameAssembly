//! Scanner Access Now Easy (SANE Network) (`sane`) reverse decompiler.
//!
//! Standard: SANE Network Protocol (saned, IANA TCP 6566).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Reads one SANE length-prefixed NUL-terminated string at `off`.
fn read_sane_str(data: &[u8], off: usize) -> Option<(&str, usize)> {
    let len = usize::try_from(c_be_u32(data, off)?).ok()?;
    let start = off.checked_add(4)?;
    if len == 0 {
        return Some(("", start));
    }
    let end = start.checked_add(len)?;
    let raw = data.get(start..end)?;
    let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
    Some((core::str::from_utf8(trimmed).ok()?, end))
}

/// Attempts to dissect a `sane` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sane(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let opcode = c_be_u32(payload, 0)?;
    if opcode > 10 {
        return None;
    }

    let mut tokens = String::from("sane");
    push_if(&mut tokens, "opcode", opcode, 0);
    let pos: usize = match opcode {
        0 => {
            let sanever = c_be_u32(payload, 4)?;
            let (user, next) = read_sane_str(payload, 8)?;
            push_if(&mut tokens, "sanever", sanever, 16_777_219);
            push_str_if(&mut tokens, "user", user, "user");
            next
        }
        2 => {
            let (device, next) = read_sane_str(payload, 4)?;
            push_str_if(&mut tokens, "device", device, "");
            next
        }
        3 | 4 | 6 | 7 | 8 => {
            let handle = c_be_u32(payload, 4)?;
            push_if(&mut tokens, "handle", handle, 0);
            8
        }
        5 => {
            let handle = c_be_u32(payload, 4)?;
            let option = c_be_u32(payload, 8)?;
            let action = c_be_u32(payload, 12)?;
            let status = c_be_u32(payload, 16)?;
            push_if(&mut tokens, "handle", handle, 0);
            push_if(&mut tokens, "option", option, 0);
            push_if(&mut tokens, "action", action, 0);
            push_if(&mut tokens, "status", status, 0);
            20
        }
        9 => {
            let (resource, next) = read_sane_str(payload, 4)?;
            push_str_if(&mut tokens, "resource", resource, "");
            next
        }
        _ => {
            let status = c_be_u32(payload, 4)?;
            push_if(&mut tokens, "status", status, 0);
            8
        }
    };
    push_bytes_if(&mut tokens, "bodyhex", payload.get(pos..)?, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Sane,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}
