//! Licklider Transmission Protocol (LTP) (`ltp`) reverse decompiler.
//!
//! Standard: RFC 5326 (UDP `1113`).

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Formats an LTP segment type nibble to its canonical keyword or decimal fallback.
fn segtype_name(val: u8) -> String {
    match val {
        0 => String::from("reddata"),
        1 => String::from("redcp"),
        2 => String::from("redeorp"),
        3 => String::from("redeob"),
        4 => String::from("greendata"),
        7 => String::from("greeneob"),
        8 => String::from("reports"),
        9 => String::from("reportack"),
        12 => String::from("cs"),
        13 => String::from("csack"),
        other => other.to_string(),
    }
}

/// Decodes one RFC 5326 SDNV from `data` at `off`.
fn read_sdnv(data: &[u8], mut off: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    for _ in 0..9 {
        let b = *data.get(off)?;
        off += 1;
        val = val.checked_shl(7)?.checked_add(u64::from(b & 0x7F))?;
        if (b & 0x80) == 0 {
            return Some((val, off));
        }
    }
    None
}

/// Attempts to dissect an `ltp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ltp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 7 {
        return None;
    }
    let b0 = *payload.first()?;
    let version = (b0 >> 4) & 0x0F;
    if version != 0 {
        return None;
    }
    let segtype = b0 & 0x0F;
    let (originator, p1) = read_sdnv(payload, 1)?;
    let (sessionno, p2) = read_sdnv(payload, p1)?;
    let ext = *payload.get(p2)?;
    let hdrexts = (ext >> 4) & 0x0F;
    let trlexts = ext & 0x0F;
    let (clientid, p3) = read_sdnv(payload, p2 + 1)?;
    let (offset, p4) = read_sdnv(payload, p3)?;
    let (dlen, p5) = read_sdnv(payload, p4)?;
    let dend = p5.checked_add(usize::try_from(dlen).ok()?)?;
    let data = payload.get(p5..dend)?;

    let mut t = String::from("ltp");
    push_if(&mut t, "version", version, 0);
    let st = segtype_name(segtype);
    push_str_if(&mut t, "segtype", &st, "reddata");
    push_if(&mut t, "originator", originator as u32, 1);
    push_if(&mut t, "sessionno", sessionno as u32, 1);
    push_if(&mut t, "hdrexts", hdrexts, 0);
    push_if(&mut t, "trlexts", trlexts, 0);
    push_if(&mut t, "clientid", clientid as u8, 1);
    push_if(&mut t, "offset", offset as u32, 0);
    if let Ok(s) = core::str::from_utf8(data)
        && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        push_str_if(&mut t, "data", s, "test");
    } else {
        push_bytes_if(&mut t, "hexdata", data, &[]);
    }

    Some(sd(
        Protocol::Ltp,
        t,
        payload.get(dend..).unwrap_or(&[]).to_vec(),
    ))
}
