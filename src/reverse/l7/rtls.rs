//! Aruba Real-Time Location System (RTLS) (`rtls`) reverse decompiler.
//!
//! Standard: Aruba/HPE RTLS Server Protocol Specification (v2/v3).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l7::rtls::{DEFAULT_AP_MAC, DEFAULT_DATA, DEFAULT_SIGNATURE};
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_mac_if, sd};

/// Attempts to dissect a `rtls` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rtls(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 36 || payload.get(14..16)? != [0x00, 0x00] {
        return None;
    }
    let msgtype = c_be_u16(payload, 0)?;
    let msgid = c_be_u16(payload, 2)?;
    let vermaj = *payload.get(4)?;
    let vermin = *payload.get(5)?;
    let datalen = c_be_u16(payload, 6)?;
    if msgtype > 0x0015 || (vermaj != 2 && vermaj != 3) {
        return None;
    }
    let mac: [u8; 6] = payload.get(8..14)?.try_into().ok()?;
    let sig_start = payload.len().checked_sub(20)?;
    if sig_start < 16 {
        return None;
    }
    let data = payload.get(16..sig_start)?;
    let sig = payload.get(sig_start..)?;
    let mut t = String::from("rtls");
    push_hex(&mut t, "msgtype", u64::from(msgtype), 0x0014, 4);
    push_if(&mut t, "msgid", msgid, 1);
    push_if(&mut t, "vermaj", vermaj, 2);
    push_if(&mut t, "vermin", vermin, 0);
    if datalen != 0 && usize::from(datalen) != data.len() {
        push_if(&mut t, "datalen", datalen, 0);
    }
    push_mac_if(&mut t, "apmac", mac, DEFAULT_AP_MAC);
    push_bytes_if(&mut t, "data", data, &DEFAULT_DATA);
    push_bytes_if(&mut t, "signature", sig, &DEFAULT_SIGNATURE);
    Some(sd(Protocol::Rtls, t, Vec::new()))
}
