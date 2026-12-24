//! SICK CoLA B (Binary Sensor Command Language) (`sickcolab`) reverse decompiler.
//!
//! Standard: SICK CoLA-B (SOPAS) Specification (TCP `2112`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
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

/// Attempts to dissect a `sickcolab` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sickcolab(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 9 || payload.get(0..4) != Some(&[0x02, 0x02, 0x02, 0x02]) {
        return None;
    }
    let body_len = usize::try_from(c_be_u32(payload, 4)?).ok()?;
    let body_end = 8usize.checked_add(body_len)?;
    let body = payload.get(8..body_end)?;
    let wire_xor = *payload.get(body_end)?;
    let calc_xor = body.iter().fold(0u8, |acc, &b| acc ^ b);

    let mut t = String::from("sickcolab");
    if body.len() >= 4
        && body.get(3) == Some(&b' ')
        && let Some(kw) = cmdtype_kw(body.get(0..3)?)
    {
        push_str_if(&mut t, "cmdtype", kw, "srn");
        let rest = body.get(4..)?;
        if kw == "sfa" && rest.len() == 2 {
            push_if(&mut t, "faultcode", c_be_u16(rest, 0)?, 0);
        } else {
            let cmd_end = rest
                .iter()
                .position(|&b| !(0x21..=0x7E).contains(&b))
                .unwrap_or(rest.len());
            if let Ok(cmd) = core::str::from_utf8(rest.get(..cmd_end)?) {
                push_str_if(&mut t, "command", cmd, "LMDscandat");
            }
            push_bytes_if(&mut t, "args", rest.get(cmd_end..)?, &[]);
        }
    } else {
        push_bytes_if(&mut t, "raw", body, &[]);
    }

    if wire_xor == (calc_xor ^ 0xFF) {
        push_bool_if(&mut t, "badxor", true, false);
    } else if wire_xor != calc_xor {
        push_if(&mut t, "checksumxor", wire_xor, 0);
    }

    Some(sd(
        Protocol::Sickcolab,
        t,
        payload.get(body_end + 1..).unwrap_or(&[]).to_vec(),
    ))
}
