//! Art-Net (DMX512 over UDP) (`artnet`) reverse decompiler.
//!
//! Standard: Artistic Licence Art-Net 4 (UDP `6454`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_le_u16};
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower, push_if, push_str_if, sd};
use alloc::string::{String, ToString};
use core::fmt::Write as _;

/// Default DMX512 channel levels (`ff804000`).
const DEFAULT_DMX: &[u8] = &[0xFF, 0x80, 0x40, 0x00];

/// Formats an Art-Net opcode `u16` to its canonical keyword or decimal fallback.
fn opcode_name(val: u16) -> String {
    match val {
        0x2000 => String::from("artpoll"),
        0x2100 => String::from("artpollreply"),
        0x2300 => String::from("artdiagdata"),
        0x5000 => String::from("artdmx"),
        0x5100 => String::from("artnzs"),
        0x5200 => String::from("artsync"),
        0x6000 => String::from("artaddress"),
        other => other.to_string(),
    }
}

/// Reads a NUL-terminated ASCII slice cleanly.
fn cstr_slice(raw: &[u8]) -> Option<&str> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    core::str::from_utf8(raw.get(..end)?).ok()
}

/// Attempts to dissect an `artnet` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_artnet(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 10 || payload.get(0..8) != Some(b"Art-Net\0") {
        return None;
    }
    let opcode = c_le_u16(payload, 8)?;
    let mut t = String::from("artnet");
    let on = opcode_name(opcode);
    push_str_if(&mut t, "opcode", &on, "artdmx");

    let end = match opcode {
        0x2000 if payload.len() >= 14 => {
            push_if(&mut t, "version", c_be_u16(payload, 10)?, 14);
            push_if(&mut t, "talktome", *payload.get(12)?, 0);
            push_if(&mut t, "priority", *payload.get(13)?, 0);
            14
        }
        0x2100 if payload.len() >= 239 => {
            if let Some(sn) = cstr_slice(payload.get(26..44)?) {
                push_str_if(&mut t, "shortname", sn, "");
            }
            if let Some(ln) = cstr_slice(payload.get(44..108)?) {
                push_str_if(&mut t, "longname", ln, "");
            }
            239
        }
        0x5200 if payload.len() >= 14 => {
            push_if(&mut t, "version", c_be_u16(payload, 10)?, 14);
            14
        }
        _ if payload.len() >= 18 => {
            let version = c_be_u16(payload, 10)?;
            let seqno = *payload.get(12)?;
            let physical = *payload.get(13)?;
            let subuni = *payload.get(14)?;
            let net = *payload.get(15)? & 0x7F;
            let dlen = usize::from(c_be_u16(payload, 16)?);
            let dend = 18usize.checked_add(dlen)?;
            let dmx = payload.get(18..dend)?;
            push_if(&mut t, "version", version, 14);
            push_if(&mut t, "seqno", seqno, 1);
            push_if(&mut t, "physical", physical, 0);
            push_if(&mut t, "universe", subuni & 0x0F, 0);
            push_if(&mut t, "subnet", (subuni >> 4) & 0x0F, 0);
            push_if(&mut t, "net", net, 0);
            push_if(&mut t, "channels", dlen as u16, 4);
            if dmx != DEFAULT_DMX && !(dlen != 4 && dmx.iter().all(|&b| b == 0)) {
                let _ = write!(t, " dmx \"{}\"", bytes_to_hex_lower(dmx));
            }
            dend
        }
        _ => return None,
    };

    Some(sd(
        Protocol::Artnet,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
