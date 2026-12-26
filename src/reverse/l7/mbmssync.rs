//! 3GPP MBMS Synchronisation Protocol (SYNC) (`mbmssync`) reverse decompiler.
//!
//! Standard: 3GPP TS 25.446 (MBMS Synchronisation Protocol, SYNC).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `mbmssync` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mbmssync(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 21 || payload.get(9..19)? != [0u8; 10] {
        return None;
    }
    let b0 = *payload.first()?;
    let pdutype = (b0 >> 4) & 0x0F;
    if !matches!(pdutype, 0 | 1 | 3) {
        return None;
    }
    let spare = b0 & 0x0F;
    let timestamp = c_be_u16(payload, 1)?;
    let pktnr = c_be_u16(payload, 3)?;
    let elapsedoct = c_be_u32(payload, 5)?;
    let crcs = c_be_u16(payload, 19)?;
    let hdrcrc = ((crcs >> 10) & 0x3F) as u8;
    let payloadcrc = crcs & 0x03FF;
    let data = payload.get(21..)?;
    let mut t = String::from("mbmssync");
    push_if(&mut t, "pdutype", pdutype, 3);
    push_if(&mut t, "spare", spare, 0);
    push_if(&mut t, "timestamp", timestamp, 0);
    push_if(&mut t, "pktnr", pktnr, 0);
    push_if(&mut t, "elapsedoct", elapsedoct, 0);
    push_if(&mut t, "hdrcrc", hdrcrc, 0);
    push_if(&mut t, "payloadcrc", payloadcrc, 0);
    push_bytes_if(&mut t, "data", data, &[]);
    Some(sd(Protocol::Mbmssync, t, Vec::new()))
}
