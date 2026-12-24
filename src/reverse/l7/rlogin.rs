//! BSD Remote Login Protocol (`rlogin`) reverse decompiler.
//!
//! Standard: RFC 1282 (TCP 513).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect an `rlogin` TCP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rlogin(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() >= 12 && payload.get(..4) == Some(&[0xff, 0xff, b's', b's']) {
        let rows = c_be_u16(payload, 4)?;
        let cols = c_be_u16(payload, 6)?;
        let xpixel = c_be_u16(payload, 8)?;
        let ypixel = c_be_u16(payload, 10)?;
        let mut tokens = String::from("rlogin");
        push_flag_if(&mut tokens, "controlmsg", true);
        push_if(&mut tokens, "rows", rows, 24);
        push_if(&mut tokens, "cols", cols, 80);
        push_if(&mut tokens, "xpixel", xpixel, 0);
        push_if(&mut tokens, "ypixel", ypixel, 0);
        return Some(ProtocolDissection {
            protocol: Protocol::Rlogin,
            tokens,
            residual_payload: payload.get(12..)?.to_vec(),
            explicit_transport: None,
        });
    }

    if payload.len() < 4 || payload.first() != Some(&0x00) {
        return None;
    }
    let rest = payload.get(1..)?;
    let n1 = rest.iter().position(|&b| b == 0)?;
    let cuser = core::str::from_utf8(rest.get(..n1)?).ok()?;
    let rest2 = rest.get(n1 + 1..)?;
    let n2 = rest2.iter().position(|&b| b == 0)?;
    let suser = core::str::from_utf8(rest2.get(..n2)?).ok()?;
    let rest3 = rest2.get(n2 + 1..)?;
    let n3 = rest3.iter().position(|&b| b == 0)?;
    let term_full = core::str::from_utf8(rest3.get(..n3)?).ok()?;
    let trailing = rest3.get(n3 + 1..)?;

    let mut tokens = String::from("rlogin");
    push_str_if(&mut tokens, "clientuser", cuser, "alice");
    push_str_if(&mut tokens, "serveruser", suser, "bob");
    if let Some((ttype, spd_str)) = term_full.rsplit_once('/')
        && let Ok(spd) = spd_str.parse::<u32>()
    {
        push_str_if(&mut tokens, "termtype", ttype, "xterm");
        push_if(&mut tokens, "termspeed", spd, 9600);
    } else {
        push_str_if(&mut tokens, "termtype", term_full, "xterm");
    }

    let residual = if !trailing.is_empty()
        && let Ok(raw) = core::str::from_utf8(trailing)
    {
        push_str_if(&mut tokens, "rawdata", raw, "");
        &[][..]
    } else {
        trailing
    };

    Some(ProtocolDissection {
        protocol: Protocol::Rlogin,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
