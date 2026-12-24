//! 3Com Network Jack (NJ200) (`njack`) reverse decompiler.
//!
//! Standard: 3Com NJ200 (UDP `5264`/`5265`).

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower, push_if, push_str_if, sd};
use alloc::string::String;
use core::fmt::Write as _;

/// Default 18-byte zero TLV payload (8B header + 18B = 26B `DEFAULT_BODY`).
const DEFAULT_TLVDATA: &[u8] = &[0; 18];

/// Attempts to dissect an `njack` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_njack(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 || payload.get(0..5) != Some(b"NJ200") {
        return None;
    }
    let msgtype = *payload.get(5)?;
    let tlvtype = payload.get(6).copied().unwrap_or(0);
    let tlvlen = payload.get(7).copied().unwrap_or(0);

    let mut t = String::from("njack");
    push_if(&mut t, "msgtype", msgtype, 0);
    push_if(&mut t, "tlvtype", tlvtype, 0);
    push_if(&mut t, "tlvlen", tlvlen, 0);

    let end = if payload.len() == 26 && payload.get(8..26) == Some(DEFAULT_TLVDATA) {
        26
    } else if tlvlen == 0 && payload.len() >= 26 {
        let raw = payload.get(8..26);
        if let Some(d) = raw
            && d != DEFAULT_TLVDATA
        {
            let _ = write!(t, " tlvdata \"{}\"", bytes_to_hex_lower(d));
        }
        26
    } else if tlvlen > 0 && payload.len() >= 8usize.saturating_add(usize::from(tlvlen)) {
        let e = 8 + usize::from(tlvlen);
        let d = payload.get(8..e)?;
        if d != DEFAULT_TLVDATA {
            if let Ok(s) = core::str::from_utf8(d)
                && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
                && !s.is_empty()
            {
                push_str_if(&mut t, "devname", s, "");
            } else {
                let _ = write!(t, " tlvdata \"{}\"", bytes_to_hex_lower(d));
            }
        }
        e
    } else {
        8.min(payload.len())
    };

    Some(sd(
        Protocol::Njack,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
