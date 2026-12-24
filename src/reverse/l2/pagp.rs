//! Cisco Port Aggregation Protocol (PAgP) (`pagp`) reverse decompiler.
//!
//! Standard: Cisco PAgP Protocol (SNAP 00:00:0C PID 0x0104).
//! Handles both raw SNAP-prefixed frames and post-Cisco-SNAP stripped slices from `reverse::l2::mod`.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `pagp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pagp(payload: &[u8]) -> Option<ProtocolDissection> {
    const SNAP: &[u8] = &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x01, 0x04];
    let has_snap = payload.starts_with(SNAP);
    let b = payload.strip_prefix(SNAP).unwrap_or(payload);
    if b.len() < 103 {
        return None;
    }
    let ver = *b.first()?;
    let pdutype = *b.get(1)?;
    let flags = *b.get(2)?;
    let b3 = *b.get(3)?;
    // Guard against misclassifying LACP (110B, [0x01, 0x01, 0x01, 0x14]) when called unguarded.
    if !has_snap && (ver != 1 || !(1..=2).contains(&pdutype) || (flags == 0x01 && b3 == 0x14)) {
        return None;
    }
    let lm = b.get(3..9)?;
    let localdevid = [lm[0], lm[1], lm[2], lm[3], lm[4], lm[5]];
    let locallearn = c_be_u16(b, 9)?;
    let localprio = *b.get(11)?;
    let localif = *b.get(12)?;
    let localgroup = c_be_u32(b, 13)?;
    let pm = b.get(17..23)?;
    let partnerdevid = [pm[0], pm[1], pm[2], pm[3], pm[4], pm[5]];
    let partnergroup = c_be_u32(b, 23)?;
    let partnerif = *b.get(27)?;
    let agport = c_be_u16(b, 28)?;
    let mut tokens = String::from("pagp");
    push_if(&mut tokens, "version", ver, 1);
    push_if(&mut tokens, "pdutype", pdutype, 1);
    push_hex(&mut tokens, "flags", u64::from(flags), 1, 2);
    push_mac_if(&mut tokens, "localdevid", localdevid, [0; 6]);
    push_if(&mut tokens, "locallearn", locallearn, 0);
    if localprio != 0 && localprio != 128 {
        push_if(&mut tokens, "localprio", localprio, 128);
    }
    push_if(&mut tokens, "localif", localif, 0);
    push_if(&mut tokens, "localgroup", localgroup, 0);
    push_mac_if(&mut tokens, "partnerdevid", partnerdevid, [0; 6]);
    push_if(&mut tokens, "partnergroup", partnergroup, 0);
    push_if(&mut tokens, "partnerif", partnerif, 0);
    push_if(&mut tokens, "agport", agport, 0);
    let consumed = if has_snap { 111usize } else { 103usize };
    Some(ProtocolDissection {
        protocol: Protocol::Pagp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
