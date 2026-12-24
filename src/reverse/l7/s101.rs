//! S101 (Ember+ Broadcast Control Framing) (`s101`) reverse decompiler.
//!
//! Standard: Lawo Ember+ S101 Framing (TCP `9000`, CRC-16/X-25 LE).

use crate::ast::Protocol;
use crate::builders::carriers::crc16_x25;
use crate::reverse::carriers::{push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Formats an S101 message type byte.
fn msgtype_name(val: u8) -> String {
    match val {
        0x0E => String::from("ember"),
        other => other.to_string(),
    }
}

/// Formats an S101 command byte.
fn cmd_name(val: u8) -> String {
    match val {
        0x00 => String::from("emberdata"),
        0x01 => String::from("keepalivereq"),
        0x02 => String::from("keepaliversp"),
        other => other.to_string(),
    }
}

/// Attempts to dissect an `s101` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_s101(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 7 || payload.first() != Some(&0xFE) {
        return None;
    }
    let eof_pos = payload.iter().position(|&b| b == 0xFF)?;
    if eof_pos < 6 {
        return None;
    }
    let escaped = payload.get(1..eof_pos)?;
    let mut unesc = Vec::with_capacity(escaped.len());
    let mut i = 0usize;
    while i < escaped.len() {
        let b = *escaped.get(i)?;
        if b == 0xF8 {
            let next = *escaped.get(i + 1)?;
            unesc.push(next ^ 0x20);
            i += 2;
        } else {
            unesc.push(b);
            i += 1;
        }
    }
    if unesc.len() < 6 {
        return None;
    }
    let raw_end = unesc.len() - 2;
    let raw = unesc.get(..raw_end)?;
    let crc_bytes: [u8; 2] = unesc.get(raw_end..)?.try_into().ok()?;
    let wire_crc = u16::from_le_bytes(crc_bytes);
    let calc_crc = crc16_x25(raw);

    let slot = *raw.first()?;
    let msgtype = *raw.get(1)?;
    let cmd = *raw.get(2)?;
    let version = *raw.get(3)?;

    let mut t = String::from("s101");
    push_if(&mut t, "slot", slot, 0);
    let mt = msgtype_name(msgtype);
    push_str_if(&mut t, "msgtype", &mt, "ember");
    let cn = cmd_name(cmd);
    push_str_if(&mut t, "cmd", &cn, "keepalivereq");
    push_if(&mut t, "version", version, 1);

    if raw.len() >= 8 {
        push_if(&mut t, "flags", *raw.get(4)?, 192);
        push_if(&mut t, "dtd", *raw.get(5)?, 1);
        push_if(&mut t, "appminor", *raw.get(6)?, 1);
        push_if(&mut t, "appmajor", *raw.get(7)?, 2);
        push_bytes_if(&mut t, "glow", raw.get(8..)?, &[]);
    }
    if wire_crc != calc_crc {
        push_bool_if(&mut t, "badcrc", true, false);
    }

    Some(sd(
        Protocol::S101,
        t,
        payload.get(eof_pos + 1..).unwrap_or(&[]).to_vec(),
    ))
}
