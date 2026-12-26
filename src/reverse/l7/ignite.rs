//! Apache Ignite Thin Client Protocol (`ignite`) reverse decompiler.
//!
//! Standard: Apache Ignite Binary Client Protocol (<https://ignite.apache.org/docs/latest/thin-clients/binary-client-protocol>).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, c_le_u64, push_bytes_if};
use crate::reverse::l7::push_str_mod;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Reads an optional Apache Ignite binary string (`0x65` null or `0x09` + LE `u32` len + UTF-8).
fn read_ignite_str(data: &[u8], off: usize) -> Option<(Option<&str>, usize)> {
    match *data.get(off)? {
        0x65 => Some((None, off.checked_add(1)?)),
        0x09 => {
            let len = usize::try_from(c_le_u32(data, off.checked_add(1)?)?).ok()?;
            let start = off.checked_add(5)?;
            let end = start.checked_add(len)?;
            let text = core::str::from_utf8(data.get(start..end)?).ok()?;
            Some((Some(text), end))
        }
        _ => None,
    }
}

/// Attempts to dissect an `ignite` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ignite(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let msg_len = usize::try_from(c_le_u32(payload, 0)?).ok()?;
    let end = 4usize.checked_add(msg_len)?;
    if msg_len < 8 || end > payload.len() {
        return None;
    }
    let frame = payload.get(4..end)?;
    let mut out = String::from("ignite");

    if *frame.first()? == 1 && *frame.get(7)? == 2 {
        let vermajor = c_le_u16(frame, 1)?;
        let verminor = c_le_u16(frame, 3)?;
        let verpatch = c_le_u16(frame, 5)?;
        push_if(&mut out, "vermajor", vermajor, 1);
        push_if(&mut out, "verminor", verminor, 7);
        push_if(&mut out, "verpatch", verpatch, 0);
        if frame.len() > 8 {
            let (user, p1) = read_ignite_str(frame, 8)?;
            let (passwd, p2) = read_ignite_str(frame, p1)?;
            if p2 != frame.len() {
                return None;
            }
            if let Some(u) = user {
                push_str_mod(&mut out, "user", u);
            }
            if let Some(p) = passwd {
                push_str_mod(&mut out, "passwd", p);
            }
        }
        return Some(sd(
            Protocol::Ignite,
            out,
            payload.get(end..).unwrap_or(&[]).to_vec(),
        ));
    }

    if msg_len >= 10 {
        let opcode = c_le_u16(frame, 0)?;
        let reqid = c_le_u64(frame, 2)?;
        let body = frame.get(10..)?;
        if opcode == 0 && reqid == 0 && body.is_empty() {
            out.push_str(" opcode 0");
        } else {
            if opcode != 0 {
                let _ = write!(out, " opcode {opcode}");
            }
            if reqid != 0 {
                let _ = write!(out, " reqid {reqid}");
            }
            push_bytes_if(&mut out, "body", body, &[]);
        }
        return Some(sd(
            Protocol::Ignite,
            out,
            payload.get(end..).unwrap_or(&[]).to_vec(),
        ));
    }
    None
}
