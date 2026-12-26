//! On-Demand Mail Relay (ODMR) (`odmr`) reverse decompiler.
//!
//! Standard: RFC 2645 (<https://datatracker.ietf.org/doc/html/rfc2645>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `odmr` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_odmr(payload: &[u8]) -> Option<ProtocolDissection> {
    let end = payload
        .windows(2)
        .position(|w| w == b"\r\n")
        .or_else(|| payload.iter().position(|&b| b == b'\n'))?;
    let sep = if payload.get(end..end.saturating_add(2)) == Some(b"\r\n") {
        2usize
    } else {
        1usize
    };
    let line = is_printable_ascii_str(payload.get(..end)?)?;
    let rest = payload.get(end.checked_add(sep)?..)?;
    let mut t = String::from("odmr");
    if line.len() >= 3
        && line.as_bytes().get(..3)?.iter().all(u8::is_ascii_digit)
        && (line.len() == 3 || line.as_bytes().get(3) == Some(&b' '))
    {
        let status = line.get(..3)?.parse::<u16>().ok()?;
        let msg = line.get(4..).unwrap_or("");
        push_if(&mut t, "status", status, 0);
        push_str_if(&mut t, "message", msg, "OK");
        return Some(sd(Protocol::Odmr, t, rest.to_vec()));
    }
    let (cmd, arg) = match line.split_once(' ') {
        Some((c, a)) => (c, a),
        None => (line, ""),
    };
    if !matches!(cmd, "EHLO" | "AUTH" | "ATRN" | "QUIT") {
        return None;
    }
    push_str_if(&mut t, "command", cmd, "ATRN");
    match cmd {
        "QUIT" => {
            if !arg.is_empty() {
                return None;
            }
        }
        "AUTH" => {
            let (mech, authdata) = match arg.split_once(' ') {
                Some((m, d)) => (m, Some(d)),
                None => (arg, None),
            };
            push_str_if(&mut t, "mechanism", mech, "CRAM-MD5");
            if let Some(d) = authdata {
                push_str_if(&mut t, "authdata", d, "");
            }
        }
        _ => {
            push_str_if(&mut t, "domain", arg, "example.test");
        }
    }
    Some(sd(Protocol::Odmr, t, rest.to_vec()))
}
