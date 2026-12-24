//! Dictionary Server Protocol (DICT) (`dictp`) reverse decompiler.
//!
//! Standard: RFC 2229 (<https://datatracker.ietf.org/doc/html/rfc2229>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::l7::find_subslice;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `dictp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dictp(payload: &[u8]) -> Option<ProtocolDissection> {
    let crlf = find_subslice(payload, b"\r\n")?;
    let line = core::str::from_utf8(payload.get(..crlf)?).ok()?;
    let mut end = crlf + 2;
    let mut t = String::from("dictp");
    if line.len() >= 3 && line.as_bytes()[..3].iter().all(u8::is_ascii_digit) {
        let code = line.get(..3)?.parse::<u16>().ok()?;
        let msg = line.get(4..).unwrap_or("");
        push_if(&mut t, "status", code, 0);
        push_str_if(&mut t, "msg", msg, "ok");
        if let Some(dot_rel) = find_subslice(payload.get(end..)?, b"\r\n.\r\n") {
            let def = core::str::from_utf8(payload.get(end..end + dot_rel)?).ok()?;
            push_str_if(&mut t, "definition", def, "");
            end += dot_rel + 5;
        }
    } else {
        let parts: Vec<&str> = line.split(' ').collect();
        match parts.first().copied()? {
            "DEFINE" if parts.len() == 3 => {
                push_str_if(&mut t, "database", parts[1], "*");
                push_str_if(&mut t, "word", parts[2], "packet");
            }
            "MATCH" if parts.len() == 4 => {
                push_str_if(&mut t, "command", "MATCH", "DEFINE");
                push_str_if(&mut t, "database", parts[1], "*");
                push_str_if(&mut t, "strategy", parts[2], ".");
                push_str_if(&mut t, "word", parts[3], "packet");
            }
            "CLIENT" => {
                let c = line.strip_prefix("CLIENT ")?.trim_matches('"');
                push_str_if(&mut t, "command", "CLIENT", "DEFINE");
                push_str_if(&mut t, "client", c, "");
            }
            cmd @ ("SHOW" | "AUTH" | "STATUS" | "HELP" | "QUIT") => {
                push_str_if(&mut t, "command", cmd, "DEFINE");
            }
            _ => return None,
        }
    }
    Some(sd(
        Protocol::Dictp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
