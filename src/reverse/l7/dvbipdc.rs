//! ETSI DVB-IPDC ESG Bootstrap (`dvbipdc`) reverse decompiler.
//!
//! Standard: ETSI TS 102 471 / RFC 5775 ALC (UDP `9214`).

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower, push_if, sd};
use alloc::string::String;
use core::fmt::Write as _;

/// Default 12-byte ALC trailing body.
const DEFAULT_DATA: &[u8] = &[0; 12];

/// Attempts to dissect a `dvbipdc` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dvbipdc(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 || payload.first().is_none_or(|b| (b >> 4) != 1) {
        return None;
    }
    let b0 = *payload.first()?;
    let b1 = *payload.get(1)?;
    let hdrlen = *payload.get(2)?;
    let codepoint = *payload.get(3)?;
    let data = payload.get(4..)?;

    let mut t = String::from("dvbipdc");
    push_if(&mut t, "alcver", (b0 >> 4) & 0x0F, 1);
    push_if(&mut t, "cflag", (b0 >> 2) & 0x03, 0);
    push_bool_if(&mut t, "sflag", (b0 & 0x01) != 0, false);
    push_if(&mut t, "oflag", (b1 >> 6) & 0x03, 0);
    push_bool_if(&mut t, "hflag", (b1 & 0x20) != 0, false);
    push_bool_if(&mut t, "tflag", (b1 & 0x10) != 0, false);
    push_bool_if(&mut t, "aflag", (b1 & 0x02) != 0, false);
    push_bool_if(&mut t, "bflag", (b1 & 0x01) != 0, false);
    push_if(&mut t, "hdrlen", hdrlen, 0);
    push_if(&mut t, "codepoint", codepoint, 0);
    if data != DEFAULT_DATA {
        let _ = write!(t, " data \"{}\"", bytes_to_hex_lower(data));
    }

    Some(sd(Protocol::Dvbipdc, t, alloc::vec![]))
}
