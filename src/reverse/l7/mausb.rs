//! Media Agnostic USB (MA-USB) (`mausb`) reverse decompiler.
//!
//! Standard: USB-IF Media Agnostic USB (MA-USB) Specification v1.0.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_le_u16;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `mausb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mausb(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let b0 = *payload.first()?;
    let version = b0 & 0x0F;
    let flags = (b0 >> 4) & 0x0F;
    let msgtype = *payload.get(1)?;
    let length = c_le_u16(payload, 2)?;
    if (length != 12 && length != 17) || payload.len() < usize::from(length) {
        return None;
    }
    let ephandle = c_le_u16(payload, 4)?;
    let devaddr = *payload.get(6)?;
    let ssid = *payload.get(7)?;
    let status = *payload.get(8)?;
    let s0 = *payload.get(9)?;
    let s1 = *payload.get(10)?;
    let s2 = *payload.get(11)?;
    let seqnum = u32::from_le_bytes([s0, s1, s2, 0]);
    let mut t = String::from("mausb");
    push_if(&mut t, "version", version, 1);
    push_if(&mut t, "flags", flags, 0);
    push_if(&mut t, "msgtype", msgtype, 0);
    push_if(&mut t, "ephandle", ephandle, 1);
    push_if(&mut t, "devaddr", devaddr, 0);
    push_if(&mut t, "ssid", ssid, 0);
    push_if(&mut t, "status", status, 0);
    push_if(&mut t, "seqnum", seqnum, 0);
    if length == 17 {
        let devhandle = c_le_u16(payload, 12)?;
        let token = c_le_u16(payload, 14)?;
        let reqid = *payload.get(16)?;
        push_if(&mut t, "devhandle", devhandle, 0);
        push_if(&mut t, "token", token, 0);
        push_if(&mut t, "reqid", reqid, 0);
    }
    Some(sd(
        Protocol::Mausb,
        t,
        payload.get(usize::from(length)..)?.to_vec(),
    ))
}
