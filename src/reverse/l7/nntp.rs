//! Network News Transfer Protocol (NNTP) (`nntp`) reverse decompiler.
//!
//! Standard: RFC 3977 / RFC 4643 (TCP 119).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Known RFC 3977 / RFC 4643 NNTP command verbs (lowercase).
const VERBS: &[&str] = &[
    "capabilities",
    "mode",
    "group",
    "listgroup",
    "next",
    "last",
    "article",
    "head",
    "body",
    "stat",
    "post",
    "ihave",
    "list",
    "newgroups",
    "newnews",
    "authinfo",
    "help",
    "date",
    "over",
    "hdr",
    "quit",
];

/// Attempts to dissect an `nntp` command or response line back into canonical `.frasm` tokens.
pub(crate) fn dissect_nntp(payload: &[u8]) -> Option<ProtocolDissection> {
    let crlf = payload.windows(2).position(|w| w == b"\r\n")?;
    let first_line_bytes = payload.get(..crlf)?;
    if first_line_bytes.is_empty() || !first_line_bytes.iter().all(|&b| (0x20..=0x7e).contains(&b))
    {
        return None;
    }
    let first_line = core::str::from_utf8(first_line_bytes).ok()?;
    let after_first = payload.get(crlf + 2..)?;

    let (multiline, residual) =
        if let Some(end_pos) = after_first.windows(5).position(|w| w == b"\r\n.\r\n") {
            let ml = core::str::from_utf8(after_first.get(..end_pos)?).ok()?;
            (Some(ml), after_first.get(end_pos + 5..)?)
        } else {
            (None, after_first)
        };

    let mut tokens = String::from("nntp");
    let first_bytes = first_line.as_bytes();
    if first_bytes.len() >= 3 && first_bytes.get(..3)?.iter().all(u8::is_ascii_digit) {
        let code: u16 = first_line.get(..3)?.parse().ok()?;
        if !(100..=599).contains(&code) {
            return None;
        }
        let text = first_line.get(3..)?.trim_start();
        push_if(&mut tokens, "statuscode", code, 0);
        push_str_if(&mut tokens, "statustext", text, "OK");
    } else {
        let mut parts = first_line.split_whitespace();
        let verb_lower = parts.next()?.to_ascii_lowercase();
        if !VERBS.contains(&verb_lower.as_str()) {
            return None;
        }
        push_str_if(&mut tokens, "cmd", &verb_lower, "capabilities");
        match verb_lower.as_str() {
            "authinfo" => {
                if let Some(sub) = parts.next()
                    && let Some(val) = parts.next()
                {
                    if sub.eq_ignore_ascii_case("user") {
                        push_str_if(&mut tokens, "authuser", val, "");
                    } else if sub.eq_ignore_ascii_case("pass") {
                        push_str_if(&mut tokens, "authpass", val, "");
                    }
                }
            }
            "list" => {
                if let Some(kw) = parts.next() {
                    push_str_if(&mut tokens, "listkw", kw, "");
                }
                if let Some(ng) = parts.next() {
                    push_str_if(&mut tokens, "newsgroup", ng, "");
                }
            }
            "hdr" => {
                if let Some(h) = parts.next() {
                    push_str_if(&mut tokens, "headername", h, "");
                }
                if let Some(r) = parts.next() {
                    push_str_if(&mut tokens, "range", r, "");
                }
            }
            "over" => {
                if let Some(r) = parts.next() {
                    push_str_if(&mut tokens, "range", r, "");
                }
            }
            "group" | "listgroup" | "newnews" => {
                if let Some(ng) = parts.next() {
                    push_str_if(&mut tokens, "newsgroup", ng, "");
                }
                if let Some(r) = parts.next() {
                    push_str_if(&mut tokens, "range", r, "");
                }
            }
            "article" | "head" | "body" | "stat" | "ihave" => {
                if let Some(id) = parts.next() {
                    push_str_if(&mut tokens, "articleid", id, "");
                }
            }
            _ => {
                if let Some(a) = parts.next() {
                    push_str_if(&mut tokens, "newsgroup", a, "");
                }
            }
        }
    }

    if let Some(ml) = multiline {
        push_str_if(&mut tokens, "multiline", ml, "");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Nntp,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
