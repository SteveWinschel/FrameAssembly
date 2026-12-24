//! Point-to-Point Tunneling Protocol (PPTP) (`pptp`) reverse decompiler.
//!
//! Standard: RFC 2637 (TCP `1723`, magic cookie `0x1A2B3C4D`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Formats a PPTP message type `u16`.
fn msgtype_name(val: u16) -> String {
    match val {
        1 => String::from("control"),
        2 => String::from("mgmt"),
        other => other.to_string(),
    }
}

/// Formats a PPTP control message type `u16`.
fn ctrltype_name(val: u16) -> String {
    match val {
        1 => String::from("sccrq"),
        2 => String::from("sccrp"),
        3 => String::from("stopccrq"),
        4 => String::from("stopccrp"),
        5 => String::from("echorq"),
        6 => String::from("echorp"),
        7 => String::from("ocrq"),
        8 => String::from("ocrp"),
        9 => String::from("icrq"),
        10 => String::from("icrp"),
        12 => String::from("ccrq"),
        13 => String::from("cdn"),
        other => other.to_string(),
    }
}

/// Reads a NUL-terminated ASCII string from a fixed-size field slice.
fn read_cstr(raw: &[u8]) -> Option<&str> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    core::str::from_utf8(raw.get(..end)?).ok()
}

/// Attempts to dissect a `pptp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pptp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 || payload.get(4..8) != Some(&[0x1A, 0x2B, 0x3C, 0x4D]) {
        return None;
    }
    let total_len = usize::from(c_be_u16(payload, 0)?);
    if total_len < 12 || total_len > payload.len() {
        return None;
    }
    let msgtype = c_be_u16(payload, 2)?;
    let cookie = c_be_u32(payload, 4)?;
    let ctrltype = c_be_u16(payload, 8)?;

    let mut t = String::from("pptp");
    let mn = msgtype_name(msgtype);
    push_str_if(&mut t, "msgtype", &mn, "control");
    let cn = ctrltype_name(ctrltype);
    push_str_if(&mut t, "ctrltype", &cn, "sccrq");
    push_if(&mut t, "cookie", cookie, 0x1A2B_3C4D);

    if matches!(ctrltype, 5 | 6) && total_len >= 16 {
        push_if(&mut t, "callid", c_be_u32(payload, 12)? as u16, 1);
    } else if matches!(ctrltype, 12 | 13) && total_len >= 14 {
        push_if(&mut t, "callid", c_be_u16(payload, 12)?, 1);
    } else if total_len >= 156 {
        push_if(&mut t, "version", c_be_u16(payload, 12)?, 0x0100);
        push_if(&mut t, "framing", c_be_u32(payload, 16)?, 1);
        push_if(&mut t, "bearer", c_be_u32(payload, 20)?, 1);
        push_if(&mut t, "maxchannels", c_be_u16(payload, 24)?, 0);
        push_if(&mut t, "firmware", c_be_u16(payload, 26)?, 0);
        if let Some(hn) = read_cstr(payload.get(28..92)?) {
            push_str_if(&mut t, "hostname", hn, "FA");
        }
        if let Some(vn) = read_cstr(payload.get(92..156)?) {
            push_str_if(&mut t, "vendor", vn, "Vendor");
        }
    }

    Some(sd(
        Protocol::Pptp,
        t,
        payload.get(total_len..).unwrap_or(&[]).to_vec(),
    ))
}
