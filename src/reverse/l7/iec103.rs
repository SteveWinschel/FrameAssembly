//! IEC 60870-5-103 (`iec103`) reverse decompiler.
//!
//! Standard: IEC 60870-5-103 Protection Equipment Companion Standard (FT1.2 over TCP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect an `iec103` FT1.2 frame payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_iec103(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 15 || payload.get(0..4) != Some(&[0x68, 0x09, 0x09, 0x68]) {
        return None;
    }
    let body = payload.get(4..13)?;
    let csum = *payload.get(13)?;
    let stop = *payload.get(14)?;
    let expected = body.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    if stop != 0x16 || csum != expected {
        return None;
    }
    let mut out = String::from("iec103");
    push_hex(&mut out, "ctrl", u64::from(*body.first()?), 0x49, 2);
    push_if(&mut out, "linkaddr", *body.get(1)?, 1);
    push_if(&mut out, "typeid", *body.get(2)?, 7);
    push_hex(&mut out, "vsq", u64::from(*body.get(3)?), 0x81, 2);
    push_if(&mut out, "cot", *body.get(4)?, 9);
    push_if(&mut out, "asduaddr", *body.get(5)?, 1);
    push_hex(&mut out, "functype", u64::from(*body.get(6)?), 0xFF, 2);
    push_if(&mut out, "infonum", *body.get(7)?, 0);
    push_if(&mut out, "scn", *body.get(8)?, 0);
    Some(sd(
        Protocol::Iec103,
        out,
        payload.get(15..).unwrap_or(&[]).to_vec(),
    ))
}
