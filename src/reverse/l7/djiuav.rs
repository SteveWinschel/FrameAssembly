//! DJI UAV Drone Control Protocol (`djiuav`) reverse decompiler.
//!
//! Standard: DJI Phantom / UAV TCP Control Wire Format (TCP `2001`, magic `0x55BB`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_le_u16, push_bool_if};
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower, push_if, sd};
use alloc::string::String;
use core::fmt::Write as _;

/// Default BCD time bytes (`20261221153000`).
const DEFAULT_DATA: &[u8] = &[0x20, 0x26, 0x12, 0x21, 0x15, 0x30, 0x00];

/// Decodes a packed BCD byte when both nibbles are decimal digits.
fn from_bcd(byte: u8) -> Option<u8> {
    let hi = byte >> 4;
    let lo = byte & 0x0F;
    (hi <= 9 && lo <= 9).then_some(hi * 10 + lo)
}

/// Attempts to dissect a `djiuav` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_djiuav(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || payload.get(0..2) != Some(&[0x55, 0xBB]) {
        return None;
    }
    let total_len = usize::from(*payload.get(2)?);
    if total_len < 8 || total_len > payload.len() {
        return None;
    }
    let magic = c_be_u16(payload, 0)?;
    let flags = *payload.get(3)?;
    let seqno = c_le_u16(payload, 4)?;
    let pdutype = *payload.get(6)?;
    let data = payload.get(7..total_len - 1)?;
    let wire_csum = *payload.get(total_len - 1)?;
    let calc_csum = payload
        .get(..total_len - 1)?
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b));

    let mut t = String::from("djiuav");
    push_if(&mut t, "magic", magic, 0x55BB);
    push_if(&mut t, "flags", flags, 0);
    push_if(&mut t, "seqno", seqno, 1);
    push_if(&mut t, "pdutype", pdutype, 4);
    if pdutype == 4 && data.len() == 7 && data != DEFAULT_DATA && data.get(6) == Some(&0) {
        let darr: [u8; 7] = data.try_into().ok()?;
        if let (Some(c), Some(y), Some(mo), Some(d), Some(h), Some(mi)) = (
            from_bcd(darr[0]),
            from_bcd(darr[1]),
            from_bcd(darr[2]),
            from_bcd(darr[3]),
            from_bcd(darr[4]),
            from_bcd(darr[5]),
        ) {
            let year = u16::from(c) * 100 + u16::from(y);
            push_if(&mut t, "year", year, 2026);
            push_if(&mut t, "month", mo, 12);
            push_if(&mut t, "day", d, 21);
            push_if(&mut t, "hour", h, 15);
            push_if(&mut t, "minute", mi, 30);
        } else {
            let _ = write!(t, " data \"{}\"", bytes_to_hex_lower(data));
        }
    } else if data != DEFAULT_DATA {
        let _ = write!(t, " data \"{}\"", bytes_to_hex_lower(data));
    }
    if wire_csum != calc_csum {
        push_bool_if(&mut t, "badcsum", true, false);
    }

    Some(sd(
        Protocol::Djiuav,
        t,
        payload.get(total_len..).unwrap_or(&[]).to_vec(),
    ))
}
