//! Performance Co-Pilot Proxy (`pmproxy`) reverse decompiler.
//!
//! Standard: Performance Co-Pilot `pmproxy` Text Protocol (TCP `44322`).

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::String;

/// Attempts to dissect a `pmproxy` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pmproxy(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.is_empty() {
        return None;
    }
    if payload.len() >= 10
        && payload.starts_with(b"pmproxy-")
        && let Some(lf_pos) = payload.iter().position(|&b| b == b'\n')
    {
        let is_crlf = lf_pos > 0 && payload.get(lf_pos - 1) == Some(&b'\r');
        let line_end = if is_crlf { lf_pos - 1 } else { lf_pos };
        let line = core::str::from_utf8(payload.get(..line_end)?).ok()?;
        let rest = line.strip_prefix("pmproxy-")?;
        let mut parts = rest.splitn(3, ' ');
        let role = parts.next()?;
        let version = parts.next()?.parse::<u8>().ok()?;
        let extra = parts.next().unwrap_or("");

        let mut t = String::from("pmproxy");
        push_str_if(&mut t, "role", role, "server");
        push_if(&mut t, "version", version, 1);
        push_bool_if(&mut t, "crlf", is_crlf, false);
        if !extra.is_empty() {
            push_str_if(&mut t, "extras", extra, "");
        }

        return Some(sd(
            Protocol::Pmproxy,
            t,
            payload.get(lf_pos + 1..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload
        .iter()
        .all(|&b| (0x20..=0x7E).contains(&b) || matches!(b, b'\r' | b'\n'))
        && let Ok(raw) = core::str::from_utf8(payload)
    {
        let mut t = String::from("pmproxy");
        push_str_if(&mut t, "raw", raw, "");
        return Some(sd(Protocol::Pmproxy, t, alloc::vec![]));
    }
    None
}
