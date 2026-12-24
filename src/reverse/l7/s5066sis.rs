//! STANAG 5066 SIS Layer (`s5066sis`) reverse decompiler.
//!
//! Standard: NATO STANAG 5066 Subnetwork Interface Sublayer (TCP `5066`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower, push_if, push_str_if, sd};
use alloc::string::{String, ToString};
use core::fmt::Write as _;

/// Default trailing primitive body (9 zero bytes).
const DEFAULT_DATA: &[u8] = &[0; 9];

/// Formats a STANAG 5066 SIS PDU type byte to its canonical keyword or decimal fallback.
fn pdutype_name(val: u8) -> String {
    match val {
        0x01 => String::from("bindreq"),
        0x02 => String::from("bindacc"),
        0x03 => String::from("bindrej"),
        0x04 => String::from("unbindreq"),
        0x05 => String::from("unbindind"),
        0x09 => String::from("unidata"),
        0x0A => String::from("expunidata"),
        other => other.to_string(),
    }
}

/// Attempts to dissect a `s5066sis` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_s5066sis(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || payload.get(0..2) != Some(&[0x90, 0xEB]) {
        return None;
    }
    let b2 = *payload.get(2)?;
    let version = (b2 >> 4) & 0x0F;
    let extended = (b2 & 0x08) != 0;
    let pdu_len = usize::from(c_be_u16(payload, 3)?);
    if pdu_len < 3 {
        return None;
    }
    let end = 5usize.checked_add(pdu_len)?;
    if end > payload.len() {
        return None;
    }
    let pdutype = *payload.get(5)?;
    let b6 = *payload.get(6)?;
    let sapid = (b6 >> 4) & 0x0F;
    let rank = b6 & 0x0F;
    let b7 = *payload.get(7)?;
    let txmode = (b7 >> 4) & 0x0F;
    let confirm = (b7 >> 2) & 0x03;
    let inorder = (b7 & 0x02) != 0;
    let retries = b7 & 0x01;
    let data = payload.get(8..end)?;

    let mut t = String::from("s5066sis");
    push_if(&mut t, "version", version, 0);
    push_bool_if(&mut t, "extended", extended, false);
    let pt = pdutype_name(pdutype);
    push_str_if(&mut t, "pdutype", &pt, "bindreq");
    push_if(&mut t, "sapid", sapid, 0);
    push_if(&mut t, "rank", rank, 1);
    push_if(&mut t, "txmode", txmode, 0);
    push_if(&mut t, "confirm", confirm, 0);
    push_bool_if(&mut t, "inorder", inorder, false);
    push_if(&mut t, "retries", retries, 0);
    if data != DEFAULT_DATA {
        let _ = write!(t, " data \"{}\"", bytes_to_hex_lower(data));
    }

    Some(sd(
        Protocol::S5066sis,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
