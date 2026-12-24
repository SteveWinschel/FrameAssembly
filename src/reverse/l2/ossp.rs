//! IEEE 802.3 Organization Specific Slow Protocol (OSSP) (`ossp`) reverse decompiler.
//!
//! Standard: IEEE 802.3 Annex 57A (`EtherType = 0x8809`, subtype `0x0A`).

use crate::ast::Protocol;
use crate::reverse::carriers::{push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};
use alloc::string::String;

/// Attempts to dissect an `ossp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ossp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 || payload.first() != Some(&0x0A) {
        return None;
    }

    let def = crate::builders::l2::ossp::DEFAULT_BODY;
    if payload.len() >= def.len() && payload.get(..def.len()) == Some(def) {
        return Some(sd(
            Protocol::Ossp,
            String::from("ossp"),
            payload.get(def.len()..)?.to_vec(),
        ));
    }

    let subtype = *payload.first()?;
    let oui = payload.get(1..4)?;
    let b4 = payload.get(4).copied().unwrap_or(0x0c);
    let b5 = payload.get(5).copied().unwrap_or(0);
    let b6 = payload.get(6).copied().unwrap_or(0);

    let mut t = String::from("ossp");
    push_if(&mut t, "subtype", subtype, 10);
    push_bytes_if(&mut t, "oui", oui, &[0x00, 0x00, 0x00]);
    if b4 != 0x0c {
        push_if(&mut t, "ossubtype", b4, 0);
    }
    let version = (b5 >> 4) & 0x0F;
    let eventflag = (b5 & 0x08) != 0;
    let esmcflag = (b5 & 0x04) != 0;
    let ql = b6 & 0x0F;
    push_if(&mut t, "version", version, 1);
    push_bool_if(&mut t, "eventflag", eventflag, false);
    push_bool_if(&mut t, "esmcflag", esmcflag, false);
    push_if(&mut t, "ql", ql, 0);

    let mut end = payload.len().min(46);
    if let Some(&tlen) = payload.get(7) {
        let tl = usize::from(tlen);
        if tl > 0 && payload.len() >= 8usize.saturating_add(tl) {
            push_bytes_if(&mut t, "tlvdata", payload.get(8..8 + tl)?, &[]);
            end = (8 + tl).max(payload.len().min(46));
        } else if let Some(rest) = payload.get(8..payload.len().min(46)) {
            let trimmed_end = rest.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
            if trimmed_end > 0 {
                push_bytes_if(&mut t, "data", rest.get(..trimmed_end)?, &[]);
            }
        }
    }
    let padlen = end.saturating_sub(5).min(46) as u8;
    push_if(&mut t, "padlen", padlen, 41);

    Some(sd(
        Protocol::Ossp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
