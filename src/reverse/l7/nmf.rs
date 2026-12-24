//! .NET Message Framing Protocol (MC-NMF) (`nmf`) reverse decompiler.
//!
//! Standard: Microsoft MS-NMF (TCP `9389`).

use crate::ast::Protocol;
use crate::reverse::carriers::{push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Formats an MC-NMF mode byte.
fn mode_name(val: u8) -> String {
    match val {
        1 => String::from("singletonunsized"),
        2 => String::from("duplex"),
        3 => String::from("simplex"),
        4 => String::from("singletonsized"),
        other => other.to_string(),
    }
}

/// Reads a 7-bit base-128 variable-length integer from `data` at `off`.
fn read_varint(data: &[u8], mut off: usize) -> Option<(usize, usize)> {
    let mut val = 0usize;
    let mut shift = 0u32;
    for _ in 0..5 {
        let b = *data.get(off)?;
        off += 1;
        val |= usize::from(b & 0x7F).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some((val, off));
        }
        shift += 7;
    }
    None
}

/// Attempts to dissect an `nmf` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nmf(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 || payload.first().is_none_or(|&b| b > 0x0C) {
        return None;
    }
    let first = *payload.first()?;
    let mut t = String::from("nmf");
    if first != 0x00 {
        push_if(&mut t, "recordtype", first, 0);
        if first == 6
            && let Some((slen, pos)) = read_varint(payload, 1)
        {
            push_if(&mut t, "sizedlen", slen as u32, 0);
            let end = pos.checked_add(slen)?;
            push_bytes_if(&mut t, "data", payload.get(pos..end)?, &[]);
            return Some(sd(
                Protocol::Nmf,
                t,
                payload.get(end..).unwrap_or(&[]).to_vec(),
            ));
        }
        push_bytes_if(&mut t, "data", payload.get(1..)?, &[]);
        return Some(sd(Protocol::Nmf, t, alloc::vec![]));
    }

    let mut pos = 0usize;
    let mut saw_end = false;
    while pos < payload.len() {
        let rec = *payload.get(pos)?;
        match rec {
            0x00 if pos + 3 <= payload.len() => {
                push_if(&mut t, "major", *payload.get(pos + 1)?, 1);
                push_if(&mut t, "minor", *payload.get(pos + 2)?, 0);
                pos += 3;
            }
            0x01 if pos + 2 <= payload.len() => {
                let mn = mode_name(*payload.get(pos + 1)?);
                push_str_if(&mut t, "mode", &mn, "duplex");
                pos += 2;
            }
            0x02 => {
                let (vlen, p1) = read_varint(payload, pos + 1)?;
                let p2 = p1.checked_add(vlen)?;
                if let Ok(s) = core::str::from_utf8(payload.get(p1..p2)?) {
                    push_str_if(&mut t, "via", s, "");
                }
                pos = p2;
            }
            0x03 if pos + 2 <= payload.len() => {
                push_if(&mut t, "encoding", *payload.get(pos + 1)?, 0);
                pos += 2;
            }
            0x09 => {
                let (ulen, p1) = read_varint(payload, pos + 1)?;
                let p2 = p1.checked_add(ulen)?;
                if let Ok(s) = core::str::from_utf8(payload.get(p1..p2)?) {
                    push_str_if(&mut t, "upgrade", s, "");
                }
                pos = p2;
            }
            0x0C => {
                saw_end = true;
                pos += 1;
                break;
            }
            _ => break,
        }
    }
    push_bool_if(&mut t, "endpreamble", saw_end, true);

    Some(sd(
        Protocol::Nmf,
        t,
        payload.get(pos..).unwrap_or(&[]).to_vec(),
    ))
}
