//! BSD Remote Who Protocol (`who`) reverse decompiler.
//!
//! Standard: BSD `rwhod` Protocol (UDP 513).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Trims trailing NUL padding from a fixed-width ASCII/UTF-8 field.
fn read_fixed_str(bytes: &[u8]) -> Option<&str> {
    let nul = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    core::str::from_utf8(bytes.get(..nul)?).ok()
}

/// Attempts to dissect a `who` (`rwhod`) UDP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_who(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 60 {
        return None;
    }
    let whover = *payload.first()?;
    let whotype = *payload.get(1)?;
    if whover != 1 || whotype != 1 {
        return None;
    }
    let extra_len = payload.len() - 60;
    let (has_ent, res_off) = if extra_len >= 24 && extra_len.is_multiple_of(24) {
        (true, 84usize)
    } else {
        (false, 60usize)
    };

    let sendtime = c_be_u32(payload, 4)?;
    let recvtime = c_be_u32(payload, 8)?;
    let hostname = read_fixed_str(payload.get(12..44)?)?;
    let load1 = c_be_u32(payload, 44)?;
    let load5 = c_be_u32(payload, 48)?;
    let load15 = c_be_u32(payload, 52)?;
    let boottime = c_be_u32(payload, 56)?;

    let mut tokens = String::from("who");
    push_if(&mut tokens, "whover", whover, 1);
    push_if(&mut tokens, "whotype", whotype, 1);
    push_if(&mut tokens, "sendtime", sendtime, 1_700_000_000);
    push_if(&mut tokens, "recvtime", recvtime, 1_700_000_000);
    push_str_if(&mut tokens, "hostname", hostname, "host1");
    push_if(&mut tokens, "load1", load1, 0);
    push_if(&mut tokens, "load5", load5, 0);
    push_if(&mut tokens, "load15", load15, 0);
    push_if(&mut tokens, "boottime", boottime, 1_699_999_999);

    if has_ent {
        let tty = read_fixed_str(payload.get(60..68)?)?;
        let user = read_fixed_str(payload.get(68..76)?)?;
        let idle = c_be_u32(payload, 80)?;
        push_str_if(&mut tokens, "ttyline", tty, "");
        push_str_if(&mut tokens, "username", user, "");
        push_if(&mut tokens, "idle", idle, 0);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Who,
        tokens,
        residual_payload: payload.get(res_off..)?.to_vec(),
        explicit_transport: None,
    })
}
