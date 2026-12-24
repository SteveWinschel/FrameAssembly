//! Tazmen Sniffer Protocol (TZSP) (`tzsp`) reverse decompiler.
//!
//! Standard: Tazmen Sniffer Protocol v1 (MikroTik/Network Sensors, UDP 37008).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_mac_if};

/// Attempts to dissect a `tzsp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tzsp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5 {
        return None;
    }
    let tzspver = *payload.first()?;
    let tzsptype = *payload.get(1)?;
    if tzspver != 1 || tzsptype > 5 {
        return None;
    }
    let encap = c_be_u16(payload, 2)?;

    let mut rssi = 0i8;
    let mut snr = 0u8;
    let mut rate = 0u8;
    let mut timestamp = 0u32;
    let mut fcsstatus = 0u8;
    let mut channel = 0u8;
    let mut sensormac = [0u8; 6];

    let mut pos = 4usize;
    let mut saw_end = false;
    let mut steps = 0usize;
    while pos < payload.len() && steps < 64 {
        steps += 1;
        let tag = *payload.get(pos)?;
        pos += 1;
        if tag == 0x00 {
            continue;
        }
        if tag == 0x01 {
            saw_end = true;
            break;
        }
        let len = usize::from(*payload.get(pos)?);
        pos += 1;
        let end = pos.checked_add(len)?;
        let val = payload.get(pos..end)?;
        match (tag, val.len()) {
            (10, 1) => rssi = *val.first()? as i8,
            (11, 1) => snr = *val.first()?,
            (12, 1) => rate = *val.first()?,
            (13, 4) => timestamp = c_be_u32(val, 0)?,
            (17, 1) => fcsstatus = *val.first()?,
            (18, 1) => channel = *val.first()?,
            (60, 6) => sensormac = [val[0], val[1], val[2], val[3], val[4], val[5]],
            _ => {}
        }
        pos = end;
    }
    if !saw_end {
        return None;
    }
    let inner = payload.get(pos..)?;
    let default_inner = crate::builders::l7::tzsp::DEFAULT_BODY.get(5..)?;

    let mut tokens = String::from("tzsp");
    push_if(&mut tokens, "tzspver", tzspver, 1);
    push_if(&mut tokens, "tzsptype", tzsptype, 0);
    push_if(&mut tokens, "encap", encap, 1);
    push_if(&mut tokens, "rssi", rssi, 0);
    push_if(&mut tokens, "snr", snr, 0);
    push_if(&mut tokens, "rate", rate, 0);
    push_if(&mut tokens, "timestamp", timestamp, 0);
    push_if(&mut tokens, "channel", channel, 0);
    push_if(&mut tokens, "fcsstatus", fcsstatus, 0);
    push_mac_if(&mut tokens, "sensormac", sensormac, [0; 6]);
    push_bytes_if(&mut tokens, "innerhex", inner, default_inner);

    Some(ProtocolDissection {
        protocol: Protocol::Tzsp,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}
