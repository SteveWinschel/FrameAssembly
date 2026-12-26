//! Referral Whois (RWhois v1.5) (`rwhois`) reverse decompiler.
//!
//! Standard: RFC 2167 (<https://datatracker.ietf.org/doc/html/rfc2167>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `rwhois` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rwhois(payload: &[u8]) -> Option<ProtocolDissection> {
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
    if line.is_empty() {
        return None;
    }
    let mut t = String::from("rwhois");
    if let Some(ref_uri) = line.strip_prefix("%referral ") {
        push_str_if(&mut t, "referral", ref_uri, "");
        return Some(sd(Protocol::Rwhois, t, rest.to_vec()));
    }
    if line.starts_with('%') {
        push_str_if(&mut t, "status", line, "");
        return Some(sd(Protocol::Rwhois, t, rest.to_vec()));
    }
    if let Some(lim_s) = line.strip_prefix("-limit ")
        && let Ok(lim) = lim_s.parse::<u32>()
    {
        push_str_if(&mut t, "directive", "-limit", "");
        push_if(&mut t, "limit", lim, 100);
        return Some(sd(Protocol::Rwhois, t, rest.to_vec()));
    }
    let (head, tail) = match line.split_once(' ') {
        Some((h, tl)) => (h, Some(tl)),
        None => (line, None),
    };
    if matches!(
        head,
        "-rwhois"
            | "-limit"
            | "-holdconnect"
            | "-forward"
            | "-display"
            | "-soa"
            | "-status"
            | "-quit"
    ) {
        push_str_if(&mut t, "directive", head, "");
        if let Some(q) = tail {
            push_str_if(&mut t, "query", q, "");
        }
        return Some(sd(Protocol::Rwhois, t, rest.to_vec()));
    }
    if line.contains('\n') || !rest.is_empty() && rest.starts_with(b"%") {
        let full = core::str::from_utf8(payload).ok()?;
        let trimmed = full.strip_suffix("\r\n").unwrap_or(full);
        push_str_if(&mut t, "response", trimmed, "");
        return Some(sd(Protocol::Rwhois, t, Vec::new()));
    }
    push_str_if(&mut t, "query", line, "10.0.0.0/24");
    Some(sd(Protocol::Rwhois, t, rest.to_vec()))
}
