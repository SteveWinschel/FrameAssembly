//! Riemann Event Stream Protocol (`riemann`) reverse decompiler.
//!
//! Standard: Riemann Protobuf Wire Protocol (riemann.io, TCP 5555).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, c_le_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_str_if};

/// Default raw Protobuf `Msg` bytes (`ok = true`).
const DEFAULT_DATA: &[u8] = &[0x10, 0x01];

/// Reads a bounded protobuf base-128 varint starting at `*pos`.
fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut acc = 0u64;
    for shift in (0u32..70).step_by(7) {
        let byte = *buf.get(*pos)?;
        *pos = pos.checked_add(1)?;
        let low = u64::from(byte & 0x7F);
        if shift >= 63 && low > 1 {
            return None;
        }
        acc |= low << shift;
        if (byte & 0x80) == 0 {
            return Some(acc);
        }
    }
    None
}

/// Appends a finite IEEE 754 `f32` modifier token, quoting negative or exponential forms.
fn push_f32_present(out: &mut String, kw: &str, bits: u32) -> Option<()> {
    let val = f32::from_bits(bits);
    if !val.is_finite() {
        return None;
    }
    let rendered = format!("{val}");
    if rendered.starts_with('-') || rendered.contains(['e', 'E']) {
        let _ = write!(out, " {kw} \"{rendered}\"");
    } else {
        let _ = write!(out, " {kw} {rendered}");
    }
    Some(())
}

/// Decodes one Riemann `Event` protobuf submessage into modifier tokens.
fn decode_event(ev: &[u8], tokens: &mut String) -> Option<()> {
    let mut pos = 0usize;
    while pos < ev.len() {
        let tag = read_varint(ev, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            (2, 2) | (3, 2) | (4, 2) => {
                let len = usize::try_from(read_varint(ev, &mut pos)?).ok()?;
                let end = pos.checked_add(len)?;
                let text = core::str::from_utf8(ev.get(pos..end)?).ok()?;
                pos = end;
                let kw = match field {
                    2 => "state",
                    3 => "service",
                    _ => "evhost",
                };
                push_str_if(tokens, kw, text, "");
            }
            (8, 5) | (15, 5) => {
                let bits = c_le_u32(ev, pos)?;
                pos = pos.checked_add(4)?;
                let kw = if field == 8 { "evttl" } else { "metric" };
                push_f32_present(tokens, kw, bits)?;
            }
            _ => return None,
        }
    }
    Some(())
}

/// Attempts to dissect a `riemann` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_riemann(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 || *payload.first()? >= 0xF8 {
        return None;
    }
    let msg_len = usize::try_from(c_be_u32(payload, 0)?).ok()?;
    if msg_len < 2 || 4usize.checked_add(msg_len)? != payload.len() {
        return None;
    }
    let msg = payload.get(4..)?;

    let mut pos = 0usize;
    let mut ok = None;
    let mut error = None;
    let mut ev_tokens = String::new();
    let mut event_count = 0usize;
    let mut semantic = true;

    while pos < msg.len() {
        let tag = read_varint(msg, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            (2, 0) => {
                let v = read_varint(msg, &mut pos)?;
                if v > 1 {
                    semantic = false;
                } else {
                    ok = Some(v == 1);
                }
            }
            (3, 2) => {
                let len = usize::try_from(read_varint(msg, &mut pos)?).ok()?;
                let end = pos.checked_add(len)?;
                let text = core::str::from_utf8(msg.get(pos..end)?).ok()?;
                pos = end;
                error = Some(text);
            }
            (6, 2) => {
                let len = usize::try_from(read_varint(msg, &mut pos)?).ok()?;
                let end = pos.checked_add(len)?;
                let ev = msg.get(pos..end)?;
                pos = end;
                event_count += 1;
                if event_count > 1 || decode_event(ev, &mut ev_tokens).is_none() {
                    semantic = false;
                }
            }
            (_, 0) => {
                read_varint(msg, &mut pos)?;
                semantic = false;
            }
            (_, 1) => {
                pos = pos.checked_add(8)?;
                if pos > msg.len() {
                    return None;
                }
                semantic = false;
            }
            (_, 2) => {
                let len = usize::try_from(read_varint(msg, &mut pos)?).ok()?;
                pos = pos.checked_add(len)?;
                if pos > msg.len() {
                    return None;
                }
                semantic = false;
            }
            (_, 5) => {
                pos = pos.checked_add(4)?;
                if pos > msg.len() {
                    return None;
                }
                semantic = false;
            }
            _ => return None,
        }
    }

    let mut tokens = String::from("riemann");
    if semantic {
        if let Some(ok_val) = ok {
            push_bool_if(&mut tokens, "ok", ok_val, true);
        }
        if let Some(err) = error {
            push_str_if(&mut tokens, "error", err, "");
        }
        tokens.push_str(&ev_tokens);
    } else {
        push_bytes_if(&mut tokens, "data", msg, DEFAULT_DATA);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Riemann,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
