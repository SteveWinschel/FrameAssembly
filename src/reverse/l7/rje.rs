//! Remote Job Entry (RJE) (`rje`) reverse decompiler.
//!
//! Standard: RFC 407 (<https://datatracker.ietf.org/doc/html/rfc407>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `rje` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rje(payload: &[u8]) -> Option<ProtocolDissection> {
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
    let mut t = String::from("rje");
    if line.len() >= 3
        && line.as_bytes().get(..3)?.iter().all(u8::is_ascii_digit)
        && (line.len() == 3 || line.as_bytes().get(3) == Some(&b' '))
    {
        let status = line.get(..3)?.parse::<u16>().ok()?;
        let text = line.get(4..).unwrap_or("");
        push_if(&mut t, "status", status, 0);
        push_str_if(&mut t, "text", text, "OK");
        return Some(sd(Protocol::Rje, t, rest.to_vec()));
    }
    let (cmd, arg) = match line.split_once(' ') {
        Some((c, a)) => (c, a),
        None => (line, ""),
    };
    if !matches!(
        cmd,
        "USER" | "PASS" | "IN" | "OUT" | "STAT" | "ABORT" | "QUIT"
    ) {
        return None;
    }
    push_str_if(&mut t, "command", cmd, "USER");
    let def_arg = if cmd == "USER" { "alice" } else { "" };
    push_str_if(&mut t, "argument", arg, def_arg);
    Some(sd(Protocol::Rje, t, rest.to_vec()))
}
