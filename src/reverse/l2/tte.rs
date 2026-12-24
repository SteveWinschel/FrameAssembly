//! TTEthernet (SAE AS6802 Protocol Control Frame) (`tte`) reverse decompiler.
//!
//! Standard: SAE AS6802 (`EtherType = 0x891D`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Formats a TTE PCF type byte to its canonical keyword or decimal fallback.
fn pcftype_name(val: u8) -> String {
    match val {
        1 => String::from("unknown"),
        2 => String::from("in"),
        4 => String::from("cs"),
        8 => String::from("ca"),
        other => other.to_string(),
    }
}

/// Attempts to dissect a `tte` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tte(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 28 {
        return None;
    }

    let def = crate::builders::l2::tte::DEFAULT_BODY;
    if payload.get(..def.len()) == Some(def) {
        return Some(sd(
            Protocol::Tte,
            String::from("tte"),
            payload.get(def.len()..)?.to_vec(),
        ));
    }

    let cycle = c_be_u32(payload, 0)?;
    let membership = c_be_u32(payload, 4)?;
    let syncprio = *payload.get(8)?;
    let syncdomain = *payload.get(9)?;
    let pcftype = *payload.get(11)?;
    let pad = c_be_u16(payload, 12)?;
    let transclock = c_be_u64(payload, 14)?;
    let tail = payload.get(22..28)?;

    let mut t = String::from("tte");
    push_if(&mut t, "cycle", cycle, 16_909_060);
    push_if(&mut t, "membership", membership, 84_281_096);
    push_if(&mut t, "syncprio", syncprio, 0);
    push_if(&mut t, "syncdomain", syncdomain, 0);
    let pt = pcftype_name(pcftype);
    push_str_if(&mut t, "pcftype", &pt, "unknown");
    push_if(&mut t, "pad", pad, 0);
    push_if(&mut t, "transclock", transclock, 0);
    if tail.iter().any(|&b| b != 0) {
        push_bytes_if(&mut t, "reserved", tail, &[0; 6]);
    }

    Some(sd(
        Protocol::Tte,
        t,
        payload.get(28..).unwrap_or(&[]).to_vec(),
    ))
}
