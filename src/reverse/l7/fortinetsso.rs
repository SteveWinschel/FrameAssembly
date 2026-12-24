//! Fortinet Single Sign-On (FSSO) (`fortinetsso`) reverse decompiler.
//!
//! Standard: Fortinet FSSO Collector Agent Protocol (UDP 8000).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, push_str_if, sd};

/// Attempts to dissect a `fortinetsso` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fortinetsso(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let total_len = usize::from(c_be_u16(payload, 0)?);
    if total_len < 12 || total_len > payload.len() {
        return None;
    }
    // Disjoint from oicq (STX 0x02 .. ETX 0x03) on UDP 8000.
    if payload[0] == 0x02 && payload.last() == Some(&0x03) {
        return None;
    }
    let timestamp = c_be_u32(payload, 2)?;
    let ip = Ipv4Addr::new(payload[6], payload[7], payload[8], payload[9]);
    let payloadlen = usize::from(c_be_u16(payload, 10)?);
    if 12 + payloadlen != total_len {
        return None;
    }
    let raw_user = payload.get(12..total_len)?;
    let trimmed = raw_user.strip_suffix(&[0x00]).unwrap_or(raw_user);
    let userstr = core::str::from_utf8(trimmed).ok()?;

    let mut t = String::from("fortinetsso");
    push_if(&mut t, "timestamp", timestamp, 1_700_000_000);
    push_ip_if(&mut t, "clientip", ip, Ipv4Addr::new(10, 0, 0, 1));
    push_str_if(&mut t, "userstr", userstr, "user/domain/grp");
    Some(sd(
        Protocol::Fortinetsso,
        t,
        payload.get(total_len..).unwrap_or(&[]).to_vec(),
    ))
}
