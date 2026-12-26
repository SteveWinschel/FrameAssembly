//! Local Mail Transfer Protocol (LMTP) (`lmtp`) reverse decompiler.
//!
//! Standard: RFC 2033 (<https://datatracker.ietf.org/doc/html/rfc2033>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::find_subslice;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect an `lmtp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lmtp(payload: &[u8]) -> Option<ProtocolDissection> {
    let crlf = find_subslice(payload, b"\r\n")?;
    let line = core::str::from_utf8(payload.get(..crlf)?).ok()?;
    let mut end = crlf + 2;
    let mut t = String::from("lmtp");
    let sp_or_end = line.find(' ').unwrap_or(line.len());
    let first = line.get(..sp_or_end)?;
    if !first.is_empty() && first.len() <= 3 && first.bytes().all(|b| b.is_ascii_digit()) {
        let code = first.parse::<u16>().ok()?;
        push_if(&mut t, "status", code, 0);
        let msg = if sp_or_end < line.len() {
            line.get(sp_or_end + 1..).unwrap_or("")
        } else {
            ""
        };
        push_str_if(&mut t, "message", msg, "OK");
    } else if let Some(dom) = line.strip_prefix("LHLO ") {
        push_str_if(&mut t, "domain", dom, "mail.example.test");
    } else if let Some(addr) = line
        .strip_prefix("MAIL FROM:<")
        .and_then(|s| s.strip_suffix('>'))
    {
        push_str_if(&mut t, "command", "MAIL", "LHLO");
        push_str_if(&mut t, "mailfrom", addr, "");
    } else if let Some(addr) = line
        .strip_prefix("RCPT TO:<")
        .and_then(|s| s.strip_suffix('>'))
    {
        push_str_if(&mut t, "command", "RCPT", "LHLO");
        push_str_if(&mut t, "rcptto", addr, "");
    } else if line == "DATA" {
        push_str_if(&mut t, "command", "DATA", "LHLO");
        if let Some(dot_rel) = find_subslice(payload.get(end..)?, b"\r\n.\r\n") {
            let d = core::str::from_utf8(payload.get(end..end + dot_rel)?).ok()?;
            push_str_if(&mut t, "data", d, "");
            end += dot_rel + 5;
        }
    } else if !line.is_empty() && line.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        push_str_if(&mut t, "command", line, "LHLO");
    } else {
        return None;
    }
    Some(sd(
        Protocol::Lmtp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
