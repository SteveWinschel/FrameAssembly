//! Gearman Job Server Protocol (`gearman`) reverse decompiler.
//!
//! Standard: Gearman Binary Protocol Specification (IANA TCP 4730).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Converts a UTF-8 byte slice safely to `&str`, returning `None` on invalid UTF-8.
fn utf8(bytes: &[u8]) -> Option<&str> {
    core::str::from_utf8(bytes).ok()
}

/// Attempts to dissect a `gearman` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gearman(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let magic = payload.get(..4)?;
    let is_res = match magic {
        b"\0REQ" => false,
        b"\0RES" => true,
        _ => return None,
    };
    let pkttype = c_be_u32(payload, 4)?;
    let wire_len = c_be_u32(payload, 8)?;
    let wire_usize = usize::try_from(wire_len).ok()?;
    let body_avail = payload.len().checked_sub(12)?;
    let (data, residual, datalen_override) = if wire_usize <= body_avail {
        (
            payload.get(12..12usize.checked_add(wire_usize)?)?,
            payload.get(12usize.checked_add(wire_usize)?..)?,
            false,
        )
    } else {
        (payload.get(12..)?, &[][..], true)
    };

    let mut tokens = String::from("gearman");
    push_flag_if(&mut tokens, "res", is_res);
    push_if(&mut tokens, "pkttype", pkttype, 1);

    match pkttype {
        7 | 17 | 18 => {
            let mut parts = data.split(|&b| b == 0);
            let func = utf8(parts.next()?)?;
            let unique = utf8(parts.next().unwrap_or(&[]))?;
            push_str_if(&mut tokens, "funcname", func, "echo");
            push_str_if(&mut tokens, "uniqueid", unique, "");
        }
        9 => {
            if !data.is_empty() {
                push_str_if(&mut tokens, "funcname", utf8(data)?, "echo");
            }
        }
        11 => {
            let mut parts = data.split(|&b| b == 0);
            let handle = utf8(parts.next()?)?;
            let func = utf8(parts.next().unwrap_or(&[]))?;
            push_str_if(&mut tokens, "jobhandle", handle, "");
            push_str_if(&mut tokens, "funcname", func, "echo");
        }
        13 => {
            let mut parts = data.split(|&b| b == 0);
            let handle = utf8(parts.next()?)?;
            push_str_if(&mut tokens, "jobhandle", handle, "");
        }
        19 => {
            let mut parts = data.split(|&b| b == 0);
            let err = utf8(parts.next()?)?;
            let func = utf8(parts.next().unwrap_or(&[]))?;
            push_str_if(&mut tokens, "errcode", err, "");
            push_str_if(&mut tokens, "funcname", func, "echo");
        }
        22 => {
            push_str_if(&mut tokens, "workerid", utf8(data)?, "");
        }
        _ => {
            push_str_if(&mut tokens, "funcname", utf8(data)?, "echo");
        }
    }

    if datalen_override {
        push_if(&mut tokens, "datalen", wire_len, data.len() as u32);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Gearman,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
