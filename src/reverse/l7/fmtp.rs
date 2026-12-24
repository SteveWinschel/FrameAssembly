//! Flight Message Transfer Protocol (FMTP) (`fmtp`) reverse decompiler.
//!
//! Standard: EUROCONTROL FMTP v2.0 (TCP `8500`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Formats an FMTP message type byte to its canonical keyword or decimal fallback.
fn msgtype_name(val: u8) -> String {
    match val {
        1 => String::from("operational"),
        2 => String::from("operator"),
        3 => String::from("identification"),
        4 => String::from("system"),
        other => other.to_string(),
    }
}

/// Attempts to dissect a `fmtp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fmtp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5
        || payload.first() != Some(&2)
        || payload.get(1) != Some(&0)
        || !matches!(payload.get(4), Some(1..=4))
    {
        return None;
    }
    let version = *payload.first()?;
    let reserved = *payload.get(1)?;
    let declared_len = usize::from(c_be_u16(payload, 2)?);
    if declared_len < 5 || declared_len > payload.len() {
        return None;
    }
    let msgtype = *payload.get(4)?;
    let body = payload.get(5..declared_len)?;

    let mut t = String::from("fmtp");
    push_if(&mut t, "version", version, 2);
    push_if(&mut t, "reserved", reserved, 0);
    let mt = msgtype_name(msgtype);
    push_str_if(&mut t, "msgtype", &mt, "system");
    if let Ok(s) = core::str::from_utf8(body)
        && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        if s == "START" {
            push_str_if(&mut t, "systemid", "startup", "heartbeat");
        } else if s == "STOP" {
            push_str_if(&mut t, "systemid", "shutdown", "heartbeat");
        } else {
            push_str_if(&mut t, "data", s, "12345");
        }
    } else {
        push_bytes_if(&mut t, "hexdata", body, &[]);
    }

    Some(sd(
        Protocol::Fmtp,
        t,
        payload.get(declared_len..).unwrap_or(&[]).to_vec(),
    ))
}
