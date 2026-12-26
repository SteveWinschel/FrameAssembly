//! Fluentd Forward Protocol v1 (`fluentd`) reverse decompiler.
//!
//! Standard: Fluentd Forward Protocol v1 Spec (<https://github.com/fluent/fluentd/wiki/Forward-Protocol-Specification-v1>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Reads a MessagePack UTF-8 string starting at `off`.
fn read_mp_str(data: &[u8], off: usize) -> Option<(&str, usize)> {
    let b = *data.get(off)?;
    let (len, hdr) = if (b & 0xE0) == 0xA0 {
        (usize::from(b & 0x1F), 1usize)
    } else if b == 0xD9 {
        (usize::from(*data.get(off + 1)?), 2usize)
    } else if b == 0xDA {
        (usize::from(c_be_u16(data, off + 1)?), 3usize)
    } else if b == 0xDB {
        (usize::try_from(c_be_u32(data, off + 1)?).ok()?, 5usize)
    } else {
        return None;
    };
    let start = off.checked_add(hdr)?;
    let end = start.checked_add(len)?;
    let text = core::str::from_utf8(data.get(start..end)?).ok()?;
    Some((text, end))
}

/// Reads a MessagePack binary buffer starting at `off`.
fn read_mp_bin(data: &[u8], off: usize) -> Option<(&[u8], usize)> {
    let b = *data.get(off)?;
    let (len, hdr) = match b {
        0xC4 => (usize::from(*data.get(off + 1)?), 2usize),
        0xC5 => (usize::from(c_be_u16(data, off + 1)?), 3usize),
        0xC6 => (usize::try_from(c_be_u32(data, off + 1)?).ok()?, 5usize),
        _ => return None,
    };
    let start = off.checked_add(hdr)?;
    let end = start.checked_add(len)?;
    Some((data.get(start..end)?, end))
}

/// Reads a MessagePack unsigned 32-bit integer starting at `off`.
fn read_mp_u32(data: &[u8], off: usize) -> Option<(u32, usize)> {
    let b = *data.get(off)?;
    if b <= 0x7F {
        Some((u32::from(b), off.checked_add(1)?))
    } else if b == 0xCC {
        Some((u32::from(*data.get(off + 1)?), off.checked_add(2)?))
    } else if b == 0xCD {
        Some((u32::from(c_be_u16(data, off + 1)?), off.checked_add(3)?))
    } else if b == 0xCE {
        Some((c_be_u32(data, off + 1)?, off.checked_add(5)?))
    } else {
        None
    }
}

/// Reads a single-entry MessagePack map expecting `expected_key`.
fn read_mp_kv_str<'a>(data: &'a [u8], off: usize, expected_key: &str) -> Option<(&'a str, usize)> {
    if *data.get(off)? != 0x81 {
        return None;
    }
    let (key, p1) = read_mp_str(data, off.checked_add(1)?)?;
    if key != expected_key {
        return None;
    }
    read_mp_str(data, p1)
}

/// Attempts to dissect a `fluentd` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fluentd(payload: &[u8]) -> Option<ProtocolDissection> {
    let arr_hdr = *payload.first()?;
    if !matches!(arr_hdr, 0x92..=0x94) {
        return None;
    }
    let count = arr_hdr & 0x0F;
    let (tag, p1) = read_mp_str(payload, 1)?;
    let (mode, evtime, record, next_pos) = if let Some((ev, p2)) = read_mp_u32(payload, p1) {
        if !matches!(count, 3 | 4) {
            return None;
        }
        let (rec, p3) = read_mp_kv_str(payload, p2, "msg")?;
        ("message", ev, rec, p3)
    } else if let Some((entry, p2)) = read_mp_bin(payload, p1) {
        if !matches!(count, 2 | 3) || *entry.first()? != 0x92 {
            return None;
        }
        let (ev, e1) = read_mp_u32(entry, 1)?;
        let (rec, e2) = read_mp_kv_str(entry, e1, "msg")?;
        if e2 != entry.len() {
            return None;
        }
        ("packed", ev, rec, p2)
    } else {
        if !matches!(count, 2 | 3) || *payload.get(p1)? != 0x91 || *payload.get(p1 + 1)? != 0x92 {
            return None;
        }
        let (ev, p2) = read_mp_u32(payload, p1.checked_add(2)?)?;
        let (rec, p3) = read_mp_kv_str(payload, p2, "msg")?;
        ("forward", ev, rec, p3)
    };

    let has_chunk = (mode == "message" && count == 4) || (mode != "message" && count == 3);
    let (chunk, end_pos) = if has_chunk {
        let (c, end) = read_mp_kv_str(payload, next_pos, "chunk")?;
        (Some(c), end)
    } else {
        (None, next_pos)
    };

    let mut out = String::from("fluentd");
    push_str_if(&mut out, "mode", mode, "message");
    push_str_if(&mut out, "tag", tag, "app.test");
    push_if(&mut out, "evtime", evtime, 1_700_000_000);
    push_str_if(&mut out, "record", record, "hi");
    if let Some(c) = chunk {
        crate::reverse::l7::push_str_mod(&mut out, "chunk", c);
    }
    Some(sd(
        Protocol::Fluentd,
        out,
        payload.get(end_pos..).unwrap_or(&[]).to_vec(),
    ))
}
