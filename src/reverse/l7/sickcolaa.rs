//! SICK CoLA A (ASCII Sensor Command Language) (`sickcolaa`) reverse decompiler.
//!
//! Standard: SICK CoLA-A (SOPAS) Specification (TCP `2111`).

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::String;

/// Maps a 3-byte ASCII CoLA prefix to its lowercase keyword.
fn cmdtype_kw(prefix: &[u8]) -> Option<&'static str> {
    match prefix {
        b"sRN" => Some("srn"),
        b"sWN" => Some("swn"),
        b"sMN" => Some("smn"),
        b"sEN" => Some("sen"),
        b"sRA" => Some("sra"),
        b"sWA" => Some("swa"),
        b"sMA" => Some("sma"),
        b"sEA" => Some("sea"),
        b"sSN" => Some("ssn"),
        b"sFA" => Some("sfa"),
        _ => None,
    }
}

/// Attempts to dissect a `sickcolaa` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sickcolaa(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 || payload.first() != Some(&0x02) {
        return None;
    }
    let etx_pos = payload.iter().position(|&b| b == 0x03)?;
    if etx_pos < 2 {
        return None;
    }
    let body = payload.get(1..etx_pos)?;
    let mut t = String::from("sickcolaa");
    if let (Some(prefix), Some(rest)) = (payload.get(1..4), payload.get(4..etx_pos))
        && let Some(kw) = cmdtype_kw(prefix)
        && let Ok(text) = core::str::from_utf8(rest)
        && let Some(trimmed) = text.strip_prefix(' ')
    {
        push_str_if(&mut t, "cmdtype", kw, "srn");
        if kw == "sfa" {
            if let Ok(fc) = u16::from_str_radix(trimmed, 16) {
                push_if(&mut t, "faultcode", fc, 0);
            } else {
                push_str_if(&mut t, "command", trimmed, "LMDscandata");
            }
        } else if let Some((cmd, args)) = trimmed.split_once(' ') {
            push_str_if(&mut t, "command", cmd, "LMDscandata");
            push_str_if(&mut t, "args", args, "");
        } else {
            push_str_if(&mut t, "command", trimmed, "LMDscandata");
        }
    } else if let Ok(raw) = core::str::from_utf8(body) {
        push_str_if(&mut t, "raw", raw, "");
    } else {
        return None;
    }

    Some(sd(
        Protocol::Sickcolaa,
        t,
        payload.get(etx_pos + 1..).unwrap_or(&[]).to_vec(),
    ))
}
