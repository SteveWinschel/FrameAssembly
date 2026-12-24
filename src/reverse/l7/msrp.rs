//! Message Session Relay Protocol (`msrp`) reverse decompiler.
//!
//! Standard: RFC 4975.

use crate::ast::Protocol;
use crate::reverse::carriers::push_flag_if;
use crate::reverse::{ProtocolDissection, push_str_if};
use alloc::string::String;
use core::fmt::Write as _;

/// Attempts to dissect a `msrp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_msrp(payload: &[u8]) -> Option<ProtocolDissection> {
    let text = core::str::from_utf8(payload).ok()?;
    let rest = text.strip_prefix("MSRP ")?;
    let (hdr_part, body_and_end) = rest.split_once("\r\n\r\n")?;
    let mut lines = hdr_part.split("\r\n");
    let first = lines.next()?;
    let (txid, after_tx) = first.split_once(' ')?;

    let end_marker = alloc::format!("\r\n-------{txid}");
    let end_pos = body_and_end.find(&end_marker)?;
    let body = body_and_end.get(..end_pos)?;
    let after_marker = body_and_end.get(end_pos + end_marker.len()..)?;
    let (contflag, trail) = after_marker.split_once("\r\n")?;
    let consumed = payload.len().checked_sub(trail.len())?;

    let mut tokens = String::from("msrp");
    if let Ok(code) = after_tx
        .split_once(' ')
        .map_or(after_tx, |(c, _)| c)
        .parse::<u16>()
    {
        let _ = write!(tokens, " status {code}");
        if let Some((_, reason)) = after_tx.split_once(' ') {
            push_str_if(&mut tokens, "reason", reason, "OK");
        }
    } else {
        match after_tx {
            "SEND" => {}
            "REPORT" => push_flag_if(&mut tokens, "report", true),
            "AUTH" => push_flag_if(&mut tokens, "auth", true),
            _ => return None,
        }
    }
    push_str_if(&mut tokens, "txid", txid, "d93m");
    for line in lines {
        if let Some(v) = line.strip_prefix("To-Path: ") {
            push_str_if(&mut tokens, "topath", v, "msrp://bob.example:2855/s;tcp");
        } else if let Some(v) = line.strip_prefix("From-Path: ") {
            push_str_if(
                &mut tokens,
                "frompath",
                v,
                "msrp://alice.example:2855/s;tcp",
            );
        } else if let Some(v) = line.strip_prefix("Message-ID: ") {
            push_str_if(&mut tokens, "msgid", v, "1234");
        } else if let Some(v) = line.strip_prefix("Content-Type: ") {
            push_str_if(&mut tokens, "contenttype", v, "text/plain");
        }
    }
    push_str_if(&mut tokens, "body", body, "hello");
    push_str_if(&mut tokens, "contflag", contflag, "$");

    Some(ProtocolDissection {
        protocol: Protocol::Msrp,
        tokens,
        residual_payload: payload.get(consumed..)?.to_vec(),
        explicit_transport: None,
    })
}
