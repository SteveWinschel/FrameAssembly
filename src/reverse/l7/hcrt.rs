//! Hotline Command-Response Transaction (`hcrt`) reverse decompiler.
//!
//! Standard: Wireshark HCrt Dissector Spec (UDP 47000 / EtherType 0xF052).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, c_le_u64, push_bool_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect an `hcrt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hcrt(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let b0 = *payload.first()?;
    let b1 = *payload.get(1)?;
    let adl_word = c_le_u16(payload, 2)?;
    let tag = b0 & 0x0F;
    let msgtype = (b0 >> 4) & 0x03;
    let addrmode = (b0 >> 6) & 0x01;
    let discop = (b0 & 0x80) != 0;
    let firsten = b1 >> 4;
    let low_en = b1 & 0x0F;
    let adl = adl_word & 0x0FFF;
    let lastmsg = (adl_word & 0x8000) != 0;

    let (addr, data, consumed) = if addrmode == 1 {
        let a = c_le_u64(payload, 4)?;
        let (d, end) = if payload.len() >= 20 {
            (c_le_u64(payload, 12)?, 20usize)
        } else {
            (u64::from(c_le_u32(payload, 12)?), 16usize)
        };
        (a, d, end)
    } else {
        (
            u64::from(c_le_u32(payload, 4)?),
            c_le_u64(payload, 8)?,
            16usize,
        )
    };

    let mut out = String::from("hcrt");
    push_if(&mut out, "tag", tag, 1);
    push_if(&mut out, "msgtype", msgtype, 0);
    push_if(&mut out, "addrmode", addrmode, 0);
    push_flag_if(&mut out, "discop", discop);
    push_if(&mut out, "firsten", firsten, 0);
    if msgtype >= 2 {
        push_if(&mut out, "respcode", low_en, 0);
    } else {
        push_if(&mut out, "lasten", low_en, 0);
    }
    push_if(&mut out, "adl", adl, 0);
    push_bool_if(&mut out, "lastmsg", lastmsg, true);
    push_hex(&mut out, "addr", addr, 0, 8);
    push_hex(&mut out, "data", data, 0, 8);
    Some(sd(
        Protocol::Hcrt,
        out,
        payload.get(consumed..).unwrap_or(&[]).to_vec(),
    ))
}
