//! Yahoo! Messenger Protocol (YMSG) (`ymsg`) reverse decompiler.
//!
//! Standard: Yahoo! Messenger YMSG v9–v20 (TCP 5050).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Splits a YMSG payload on `0xC0 0x80` field delimiters.
fn split_ymsg_fields(data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i + 1 < data.len() {
        if data.get(i..i + 2) == Some(&[0xc0, 0x80]) {
            if let Some(slice) = data.get(start..i) {
                out.push(slice);
            }
            i += 2;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < data.len()
        && let Some(slice) = data.get(start..)
    {
        out.push(slice);
    }
    out
}

/// Attempts to dissect a `ymsg` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ymsg(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 || payload.get(..4) != Some(b"YMSG") {
        return None;
    }
    let ver = c_be_u16(payload, 4)?;
    let vendor = c_be_u16(payload, 6)?;
    let body_len = usize::from(c_be_u16(payload, 8)?);
    let service = c_be_u16(payload, 10)?;
    let status = c_be_u32(payload, 12)?;
    let sessionid = c_be_u32(payload, 16)?;
    let end = 20usize.checked_add(body_len)?;
    if end > payload.len() {
        return None;
    }
    let body = payload.get(20..end)?;

    let mut tokens = String::from("ymsg");
    push_if(&mut tokens, "ymsgver", ver, 16);
    push_if(&mut tokens, "vendor", vendor, 0);
    push_if(&mut tokens, "service", service, 87);
    push_if(&mut tokens, "status", status, 0);
    push_hex(&mut tokens, "sessionid", u64::from(sessionid), 0, 8);

    let fields = split_ymsg_fields(body);
    let (pairs, _) = fields.as_chunks::<2>();
    for pair in pairs {
        let key_str = core::str::from_utf8(pair[0]).ok()?;
        let val_str = core::str::from_utf8(pair[1]).ok()?;
        let key: u16 = key_str.parse().ok()?;
        match key {
            1 | 4 => push_str_if(&mut tokens, "sender", val_str, ""),
            5 => push_str_if(&mut tokens, "recipient", val_str, ""),
            14 => push_str_if(&mut tokens, "msgtext", val_str, ""),
            94 => push_str_if(&mut tokens, "challenge", val_str, ""),
            other => {
                push_if(&mut tokens, "pairkey", other, 0);
                push_str_if(&mut tokens, "pairval", val_str, "");
            }
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Ymsg,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
