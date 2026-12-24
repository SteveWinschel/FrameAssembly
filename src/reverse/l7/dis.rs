//! Distributed Interactive Simulation (DIS) (`dis`) reverse decompiler.
//!
//! Standard: IEEE 1278.1 / SISO-REF-010 (UDP `3000`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Formats a DIS PDU type byte to its canonical keyword or decimal fallback.
fn pdutype_name(val: u8) -> String {
    match val {
        1 => String::from("entitystate"),
        2 => String::from("fire"),
        3 => String::from("detonation"),
        4 => String::from("collision"),
        5 => String::from("service"),
        19 => String::from("ack"),
        22 => String::from("comment"),
        other => other.to_string(),
    }
}

/// Attempts to dissect a `dis` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dis(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let version = *payload.first()?;
    if !(1..=7).contains(&version) {
        return None;
    }
    let pdu_len = usize::from(c_be_u16(payload, 8)?);
    if pdu_len < 12 || pdu_len > payload.len() {
        return None;
    }

    let exerciseid = *payload.get(1)?;
    let pdutype = *payload.get(2)?;
    let family = *payload.get(3)?;
    let timestamp = c_be_u32(payload, 4)?;
    let padding = c_be_u16(payload, 10)?;

    let mut t = String::from("dis");
    push_if(&mut t, "version", version, 6);
    push_if(&mut t, "exerciseid", exerciseid, 1);
    let pt = pdutype_name(pdutype);
    push_str_if(&mut t, "pdutype", &pt, "entitystate");
    push_if(&mut t, "family", family, 1);
    push_if(&mut t, "timestamp", timestamp, 0);
    push_if(&mut t, "padding", padding, 0);

    if pdu_len >= 24 {
        push_if(&mut t, "site", c_be_u16(payload, 12)?, 0);
        push_if(&mut t, "appid", c_be_u16(payload, 14)?, 0);
        push_if(&mut t, "entityid", c_be_u16(payload, 16)?, 0);
        push_if(&mut t, "forceid", *payload.get(18)?, 0);
        push_if(&mut t, "kind", *payload.get(20)?, 0);
        push_if(&mut t, "domain", *payload.get(21)?, 0);
        push_if(&mut t, "country", c_be_u16(payload, 22)?, 0);
    }
    if pdu_len >= 140 && payload.get(128) == Some(&1) {
        let raw_m = payload.get(129..140)?;
        let mlen = raw_m.iter().position(|&b| b == 0).unwrap_or(raw_m.len());
        if let Ok(m) = core::str::from_utf8(raw_m.get(..mlen)?) {
            push_str_if(&mut t, "marking", m, "");
        }
    }

    Some(sd(
        Protocol::Dis,
        t,
        payload.get(pdu_len..).unwrap_or(&[]).to_vec(),
    ))
}
