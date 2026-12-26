//! Eudora POP Password Change Protocol (`poppassd`) reverse decompiler.
//!
//! Standard: poppassd de facto RFC spec (<https://www.ietf.org/archive/id/draft-gellens-password-00.txt>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `poppassd` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_poppassd(payload: &[u8]) -> Option<ProtocolDissection> {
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
    let mut t = String::from("poppassd");
    if line.len() >= 3
        && line.as_bytes().get(..3)?.iter().all(u8::is_ascii_digit)
        && (line.len() == 3 || line.as_bytes().get(3) == Some(&b' '))
    {
        let status = line.get(..3)?.parse::<u16>().ok()?;
        let msg = line.get(4..).unwrap_or("");
        push_if(&mut t, "status", status, 0);
        push_str_if(&mut t, "message", msg, "OK");
        return Some(sd(Protocol::Poppassd, t, rest.to_vec()));
    }
    let (cmd, arg) = match line.split_once(' ') {
        Some((c, a)) => (c, a),
        None => (line, ""),
    };
    if !matches!(cmd, "user" | "pass" | "newpass" | "quit") {
        return None;
    }
    push_str_if(&mut t, "command", cmd, "user");
    if cmd == "quit" {
        if !arg.is_empty() {
            return None;
        }
    } else {
        let def_val = if cmd == "user" { "alice" } else { "" };
        push_str_if(&mut t, "value", arg, def_val);
    }
    Some(sd(Protocol::Poppassd, t, rest.to_vec()))
}
