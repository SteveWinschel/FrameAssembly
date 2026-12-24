//! ISC OMAPI (Object Management API) (`omapi`) reverse decompiler.
//!
//! Standard: ISC DHCP OMAPI (TCP `7911`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Formats an OMAPI opcode `u32`.
fn opcode_name(val: u32) -> String {
    match val {
        1 => String::from("open"),
        2 => String::from("refresh"),
        3 => String::from("update"),
        4 => String::from("notify"),
        5 => String::from("status"),
        6 => String::from("delete"),
        other => other.to_string(),
    }
}

/// Attempts to dissect an `omapi` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_omapi(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || c_be_u32(payload, 0) != Some(100) {
        return None;
    }
    let version = c_be_u32(payload, 0)?;
    let hdrlen = c_be_u32(payload, 4)?;
    let mut t = String::from("omapi");
    push_if(&mut t, "version", version, 100);
    push_if(&mut t, "hdrlen", hdrlen, 24);

    let end = if payload.len() >= 32 {
        push_if(&mut t, "authid", c_be_u32(payload, 8)?, 0);
        push_if(&mut t, "authlen", c_be_u32(payload, 12)?, 0);
        let on = opcode_name(c_be_u32(payload, 16)?);
        push_str_if(&mut t, "opcode", &on, "status");
        push_if(&mut t, "handle", c_be_u32(payload, 20)?, 0);
        push_if(&mut t, "tid", c_be_u32(payload, 24)?, 0);
        push_if(&mut t, "rid", c_be_u32(payload, 28)?, 0);
        let tail = payload.get(32..)?;
        if !tail.is_empty() {
            if let Ok(s) = core::str::from_utf8(tail)
                && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
            {
                push_str_if(&mut t, "objname", s, "");
            } else {
                push_bytes_if(&mut t, "data", tail, &[]);
            }
        }
        payload.len()
    } else {
        8
    };

    Some(sd(
        Protocol::Omapi,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
