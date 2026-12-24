//! Blocks Extensible Exchange Protocol (BEEP) (`beep`) reverse decompiler.
//!
//! Standard: RFC 3080 (IANA TCP 10288).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::{push_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `beep` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_beep(payload: &[u8]) -> Option<ProtocolDissection> {
    let crlf = payload.windows(2).position(|w| w == b"\r\n")?;
    let hdr = core::str::from_utf8(payload.get(..crlf)?).ok()?;
    let mut it = hdr.split(' ');
    let msgtype = it.next()?;
    if !matches!(msgtype, "MSG" | "RPY" | "ANS" | "ERR" | "NUL" | "SEQ") {
        return None;
    }
    let ch: u32 = it.next()?.parse().ok()?;
    let mut tokens = String::from("beep");
    push_str_if(&mut tokens, "msgtype", msgtype, "RPY");
    push_if(&mut tokens, "channel", ch, 0);
    if msgtype == "SEQ" {
        let seqno: u32 = it.next()?.parse().ok()?;
        let win: u32 = it.next()?.parse().ok()?;
        push_if(&mut tokens, "seqno", seqno, 0);
        push_if(&mut tokens, "windowsize", win, 4096);
        return Some(ProtocolDissection {
            protocol: Protocol::Beep,
            tokens,
            residual_payload: payload.get(crlf + 2..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    let msgno: u32 = it.next()?.parse().ok()?;
    let more = it.next()?;
    let seqno: u32 = it.next()?.parse().ok()?;
    let size: u32 = it.next()?.parse().ok()?;
    push_if(&mut tokens, "msgno", msgno, 0);
    push_str_if(&mut tokens, "more", more, ".");
    push_if(&mut tokens, "seqno", seqno, 0);
    push_if(&mut tokens, "size", size, 10);
    if msgtype == "ANS"
        && let Some(ans_s) = it.next()
        && let Ok(ansno) = ans_s.parse::<u32>()
    {
        push_if(&mut tokens, "ansno", ansno, 0);
    }
    let after_hdr = payload.get(crlf + 2..)?;
    let end_pos = after_hdr.windows(5).position(|w| w == b"END\r\n")?;
    let inner = core::str::from_utf8(after_hdr.get(..end_pos)?).ok()?;
    if let Some(rest) = inner.strip_prefix("Content-Type: ")
        && let Some((m, b)) = rest.split_once("\r\n\r\n")
    {
        push_str_if(&mut tokens, "mime", m, "");
        push_str_if(&mut tokens, "body", b, "");
    } else if !inner.is_empty() {
        push_str_if(&mut tokens, "body", inner, "");
    }
    let consumed = crlf + 2 + end_pos + 5;
    Some(ProtocolDissection {
        protocol: Protocol::Beep,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
