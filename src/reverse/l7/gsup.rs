//! Osmocom GSUP (`gsup`) reverse decompiler.
//!
//! Standard: Osmocom GSUP Specification (TCP 4222 over IPA osmo-proto 0x05).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Decodes GSM 04.08 TBCD octets into an ASCII decimal digit string.
fn decode_tbcd(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        let lo = b & 0x0F;
        let hi = b >> 4;
        if lo <= 9 {
            out.push((b'0' + lo) as char);
        }
        if hi <= 9 {
            out.push((b'0' + hi) as char);
        }
    }
    out
}

/// Attempts to dissect a `gsup` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gsup(payload: &[u8]) -> Option<ProtocolDissection> {
    // Strictly guarded ahead of nats on TCP 4222.
    if payload.len() < 5 || payload[2] != 0xEE || payload[3] != 0x05 {
        return None;
    }
    let ipa_len = usize::from(c_be_u16(payload, 0)?);
    if ipa_len < 2 {
        return None;
    }
    let end = 3usize.checked_add(ipa_len)?;
    let gsup = payload.get(4..end)?;
    let msgtype = *gsup.first()?;

    let mut t = String::from("gsup");
    push_if(&mut t, "msgtype", msgtype, 0x08);
    let mut pos = 1usize;
    while pos + 2 <= gsup.len() {
        let tag = gsup[pos];
        let vlen = usize::from(gsup[pos + 1]);
        let vend = pos.checked_add(2 + vlen)?;
        let val = gsup.get(pos + 2..vend)?;
        pos = vend;
        match tag {
            0x01 => {
                let imsi = decode_tbcd(val);
                push_str_if(&mut t, "imsi", &imsi, "");
            }
            0x02 if val.len() == 1 => push_if(&mut t, "cause", val[0], 0),
            0x0A if val.len() == 1 => push_if(&mut t, "msgclass", val[0], 0),
            0x28 if val.len() == 1 => push_if(&mut t, "cndomain", val[0], 0),
            0x30 if val.len() == 4 => push_if(&mut t, "sessionid", c_be_u32(val, 0)?, 0),
            0x31 if val.len() == 1 => push_if(&mut t, "sessionstate", val[0], 0),
            0x32 if val.len() == 1 => push_if(&mut t, "rat", val[0], 0),
            0x60 => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut t, "sourcename", s, "");
                }
            }
            0x61 => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut t, "destname", s, "");
                }
            }
            _ => {}
        }
    }
    Some(sd(
        Protocol::Gsup,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
