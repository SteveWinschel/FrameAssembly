//! High-Speed LAN Instrument Protocol (HiSLIP) (`hislip`) reverse decompiler.
//!
//! Standard: IVI-6.1 HiSLIP (TCP `4880`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, c_be_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Formats a HiSLIP message type byte to its canonical keyword or decimal fallback.
fn msgtype_name(val: u8) -> String {
    match val {
        0 => String::from("initialize"),
        1 => String::from("initresp"),
        2 => String::from("fatalerror"),
        3 => String::from("error"),
        4 => String::from("lock"),
        6 => String::from("data"),
        7 => String::from("datalast"),
        8 => String::from("trigger"),
        11 => String::from("asyncinit"),
        12 => String::from("asyncinitresp"),
        14 => String::from("clear"),
        other => other.to_string(),
    }
}

/// Attempts to dissect a `hislip` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hislip(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 || payload.get(0..2) != Some(b"HS") {
        return None;
    }
    let msgtype = *payload.get(2)?;
    let ctrlcode = *payload.get(3)?;
    let param = c_be_u32(payload, 4)?;
    let plen = usize::try_from(c_be_u64(payload, 8)?).ok()?;
    let end = 16usize.checked_add(plen)?;
    let body = payload.get(16..end)?;

    let mut t = String::from("hislip");
    let mt = msgtype_name(msgtype);
    push_str_if(&mut t, "msgtype", &mt, "initialize");
    push_if(&mut t, "ctrlcode", ctrlcode, 0);
    if msgtype == 0 {
        let clientver = (param >> 16) as u16;
        let vendorid = (param & 0xFFFF) as u16;
        push_if(&mut t, "clientver", clientver, 1);
        push_if(&mut t, "vendorid", vendorid, 0);
    } else if matches!(msgtype, 6 | 7) {
        push_if(&mut t, "msgid", param, 0);
    } else {
        push_if(&mut t, "param", param, 65_536);
    }

    if msgtype == 0 {
        if let Ok(sub) = core::str::from_utf8(body) {
            push_str_if(&mut t, "subaddr", sub, "inst0");
        } else {
            push_bytes_if(&mut t, "hexdata", body, &[]);
        }
    } else if !body.is_empty() {
        if let Ok(s) = core::str::from_utf8(body)
            && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
        {
            push_str_if(&mut t, "data", s, "");
        } else {
            push_bytes_if(&mut t, "hexdata", body, &[]);
        }
    }

    Some(sd(
        Protocol::Hislip,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
