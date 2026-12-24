//! Sippy RTPproxy Control (`rtpproxy`) reverse decompiler.
//!
//! Standard: Sippy RTPproxy Wire Protocol.

use crate::ast::Protocol;
use crate::reverse::carriers::push_flag_if;
use crate::reverse::{ProtocolDissection, push_str_if};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::IpAddr;

/// Attempts to dissect a `rtpproxy` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rtpproxy(payload: &[u8]) -> Option<ProtocolDissection> {
    let text = core::str::from_utf8(payload).ok()?;
    let nl = text.find('\n')?;
    let line = text.get(..nl)?.trim_end_matches('\r');
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() < 2 {
        return None;
    }
    let cookie = *parts.first()?;
    let cmd = *parts.get(1)?;
    let mut tokens = String::from("rtpproxy");
    match cmd {
        "V" => {}
        "U" => push_flag_if(&mut tokens, "update", true),
        "L" => push_flag_if(&mut tokens, "lookup", true),
        "D" => push_flag_if(&mut tokens, "delete", true),
        "I" => push_flag_if(&mut tokens, "info", true),
        "R" => push_flag_if(&mut tokens, "record", true),
        "Q" => push_flag_if(&mut tokens, "query", true),
        other => push_str_if(&mut tokens, "cmd", other, "V"),
    }
    push_str_if(&mut tokens, "cookie", cookie, "12345");
    let mut idx = 2usize;
    if let Some(&tok) = parts.get(idx)
        && tok.parse::<IpAddr>().is_err()
        && tok.parse::<u16>().is_err()
    {
        push_str_if(&mut tokens, "callid", tok, "\0");
        idx += 1;
    }
    if let Some(&tok) = parts.get(idx)
        && let Ok(ip) = tok.parse::<IpAddr>()
    {
        let _ = write!(tokens, " mediaip {ip}");
        idx += 1;
    }
    if let Some(&tok) = parts.get(idx)
        && let Ok(port) = tok.parse::<u16>()
    {
        let _ = write!(tokens, " mediaport {port}");
        idx += 1;
    }
    if let Some(&tok) = parts.get(idx) {
        push_str_if(&mut tokens, "fromtag", tok, "\0");
        idx += 1;
    }
    if let Some(&tok) = parts.get(idx) {
        push_str_if(&mut tokens, "totag", tok, "\0");
    }
    Some(ProtocolDissection {
        protocol: Protocol::Rtpproxy,
        tokens,
        residual_payload: payload.get(nl + 1..)?.to_vec(),
        explicit_transport: None,
    })
}
