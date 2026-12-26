//! Finger User Information Protocol (`finger`) reverse decompiler.
//!
//! Standard: RFC 1288 Finger Protocol (TCP 79).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::find_subslice;
use crate::reverse::{ProtocolDissection, push_str_if, sd};

/// Attempts to dissect a `finger` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_finger(payload: &[u8]) -> Option<ProtocolDissection> {
    let mut t = String::from("finger");
    let Some(crlf) = find_subslice(payload, b"\r\n") else {
        if !payload.is_empty()
            && let Ok(resp) = core::str::from_utf8(payload)
            && resp
                .chars()
                .all(|c| !c.is_control() || c == '\n' || c == '\t')
        {
            push_str_if(&mut t, "response", resp, "");
            return Some(sd(Protocol::Finger, t, alloc::vec::Vec::new()));
        }
        return None;
    };
    if crlf + 2 < payload.len() || payload.contains(&b':') || payload.contains(&b' ') {
        let resp = core::str::from_utf8(payload).ok()?;
        push_str_if(&mut t, "response", resp, "");
        return Some(sd(Protocol::Finger, t, alloc::vec::Vec::new()));
    }
    let q = core::str::from_utf8(payload.get(..crlf)?).ok()?;
    push_str_if(&mut t, "query", q, "user");
    Some(sd(
        Protocol::Finger,
        t,
        payload.get(crlf + 2..).unwrap_or(&[]).to_vec(),
    ))
}
