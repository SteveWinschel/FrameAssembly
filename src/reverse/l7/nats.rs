//! NATS Client Protocol (`nats`) reverse decompiler.
//!
//! Standard: NATS Protocol Specification (<https://docs.nats.io/reference/reference-protocols/nats-protocol>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Reads the length-delimited NATS payload block immediately following `header_end`.
fn read_nats_body(payload: &[u8], header_end: usize, total_len: usize) -> Option<(&str, usize)> {
    let end = header_end.checked_add(total_len)?;
    let body = core::str::from_utf8(payload.get(header_end..end)?).ok()?;
    if payload.get(end..end.checked_add(2)?) != Some(b"\r\n") {
        return None;
    }
    Some((body, end + 2))
}

/// Attempts to dissect a `nats` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nats(payload: &[u8]) -> Option<ProtocolDissection> {
    let crlf = payload.windows(2).position(|w| w == b"\r\n")?;
    let line = core::str::from_utf8(payload.get(..crlf)?).ok()?;
    let after_line = crlf + 2;

    let mut tokens = String::from("nats");
    let end_off = if line == "PING" || line == "PONG" {
        push_str_if(&mut tokens, "command", line, "PUB");
        after_line
    } else if line == "+OK" {
        push_str_if(&mut tokens, "command", "OK", "PUB");
        after_line
    } else if let Some(rest) = line.strip_prefix("-ERR ") {
        let trimmed = rest
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .unwrap_or(rest);
        push_str_if(&mut tokens, "command", "ERR", "PUB");
        push_str_if(&mut tokens, "msgdata", trimmed, "hello");
        after_line
    } else if let Some(json) = line.strip_prefix("INFO ") {
        push_str_if(&mut tokens, "command", "INFO", "PUB");
        push_str_if(&mut tokens, "infojson", json, "");
        after_line
    } else if let Some(json) = line.strip_prefix("CONNECT ") {
        push_str_if(&mut tokens, "command", "CONNECT", "PUB");
        push_str_if(&mut tokens, "infojson", json, "");
        after_line
    } else if let Some(rest) = line.strip_prefix("SUB ") {
        let parts: Vec<&str> = rest.split(' ').filter(|s| !s.is_empty()).collect();
        push_str_if(&mut tokens, "command", "SUB", "PUB");
        match parts.as_slice() {
            [subj, sid] => {
                push_str_if(&mut tokens, "subject", subj, "orders.new");
                push_str_if(&mut tokens, "sid", sid, "1");
            }
            [subj, queue, sid] => {
                push_str_if(&mut tokens, "subject", subj, "orders.new");
                push_str_if(&mut tokens, "queue", queue, "");
                push_str_if(&mut tokens, "sid", sid, "1");
            }
            _ => return None,
        }
        after_line
    } else if let Some(rest) = line.strip_prefix("UNSUB ") {
        let parts: Vec<&str> = rest.split(' ').filter(|s| !s.is_empty()).collect();
        push_str_if(&mut tokens, "command", "UNSUB", "PUB");
        match parts.as_slice() {
            [sid] => push_str_if(&mut tokens, "sid", sid, "1"),
            [sid, max_s] => {
                let maxmsgs: u64 = max_s.parse().ok()?;
                push_str_if(&mut tokens, "sid", sid, "1");
                push_if(&mut tokens, "maxmsgs", maxmsgs, 0);
            }
            _ => return None,
        }
        after_line
    } else if let Some(rest) = line.strip_prefix("PUB ") {
        let parts: Vec<&str> = rest.split(' ').filter(|s| !s.is_empty()).collect();
        let (subj, reply, len_s) = match parts.as_slice() {
            [s, l] => (*s, "", *l),
            [s, r, l] => (*s, *r, *l),
            _ => return None,
        };
        let len: usize = len_s.parse().ok()?;
        let (body, end) = read_nats_body(payload, after_line, len)?;
        push_str_if(&mut tokens, "subject", subj, "orders.new");
        push_str_if(&mut tokens, "replyto", reply, "");
        push_str_if(&mut tokens, "msgdata", body, "hello");
        end
    } else if let Some(rest) = line.strip_prefix("HPUB ") {
        let parts: Vec<&str> = rest.split(' ').filter(|s| !s.is_empty()).collect();
        let (subj, reply, total_s) = match parts.as_slice() {
            [s, _hl, t] => (*s, "", *t),
            [s, r, _hl, t] => (*s, *r, *t),
            _ => return None,
        };
        let total: usize = total_s.parse().ok()?;
        let (body, end) = read_nats_body(payload, after_line, total)?;
        push_str_if(&mut tokens, "command", "HPUB", "PUB");
        push_str_if(&mut tokens, "subject", subj, "orders.new");
        push_str_if(&mut tokens, "replyto", reply, "");
        push_str_if(&mut tokens, "msgdata", body, "hello");
        end
    } else if let Some(rest) = line.strip_prefix("MSG ") {
        let parts: Vec<&str> = rest.split(' ').filter(|s| !s.is_empty()).collect();
        let (subj, sid, reply, len_s) = match parts.as_slice() {
            [s, id, l] => (*s, *id, "", *l),
            [s, id, r, l] => (*s, *id, *r, *l),
            _ => return None,
        };
        let len: usize = len_s.parse().ok()?;
        let (body, end) = read_nats_body(payload, after_line, len)?;
        push_str_if(&mut tokens, "command", "MSG", "PUB");
        push_str_if(&mut tokens, "subject", subj, "orders.new");
        push_str_if(&mut tokens, "replyto", reply, "");
        push_str_if(&mut tokens, "sid", sid, "1");
        push_str_if(&mut tokens, "msgdata", body, "hello");
        end
    } else {
        let rest = line.strip_prefix("HMSG ")?;
        let parts: Vec<&str> = rest.split(' ').filter(|s| !s.is_empty()).collect();
        let (subj, sid, reply, total_s) = match parts.as_slice() {
            [s, id, _hl, t] => (*s, *id, "", *t),
            [s, id, r, _hl, t] => (*s, *id, *r, *t),
            _ => return None,
        };
        let total: usize = total_s.parse().ok()?;
        let (body, end) = read_nats_body(payload, after_line, total)?;
        push_str_if(&mut tokens, "command", "HMSG", "PUB");
        push_str_if(&mut tokens, "subject", subj, "orders.new");
        push_str_if(&mut tokens, "replyto", reply, "");
        push_str_if(&mut tokens, "sid", sid, "1");
        push_str_if(&mut tokens, "msgdata", body, "hello");
        end
    };

    Some(ProtocolDissection {
        protocol: Protocol::Nats,
        tokens,
        residual_payload: payload.get(end_off..)?.to_vec(),
        explicit_transport: None,
    })
}
