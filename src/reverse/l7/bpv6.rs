//! DTN Bundle Protocol v6 (`bpv6`) reverse decompiler.
//!
//! Standard: RFC 5050 (UDP `4556`, version byte `0x06`).

use crate::ast::Protocol;
use crate::reverse::carriers::{push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::String;

/// Decodes one RFC 5050 SDNV from `data` starting at `off`, returning `(value, next_off)`.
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

/// Attempts to dissect a `bpv6` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bpv6(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 18 || payload.first() != Some(&0x06) {
        return None;
    }
    let def = crate::builders::l7::bpv6::DEFAULT_BODY;
    if payload.len() >= def.len() && payload.get(..def.len()) == Some(def) {
        return Some(sd(
            Protocol::Bpv6,
            String::from("bpv6"),
            payload.get(def.len()..)?.to_vec(),
        ));
    }
    let (flags, p1) = read_sdnv(payload, 1)?;
    let (blk_len, p2) = read_sdnv(payload, p1)?;
    let blk_end = p2.checked_add(usize::try_from(blk_len).ok()?)?;
    if blk_end > payload.len() || blk_len < 8 {
        return None;
    }
    let (ts, q1) = read_sdnv(payload, p2 + 8)?;
    let (seq, q2) = read_sdnv(payload, q1)?;
    let (life, q3) = read_sdnv(payload, q2)?;
    let (dlen, q4) = read_sdnv(payload, q3)?;
    let dend = q4.checked_add(usize::try_from(dlen).ok()?)?;
    if dend > blk_end {
        return None;
    }
    let dict_raw = payload.get(q4..dend)?;
    let dict_trim = dict_raw.strip_suffix(&[0]).unwrap_or(dict_raw);
    let dict = core::str::from_utf8(dict_trim).ok()?;

    let mut pos = blk_end;
    let mut data_slice: &[u8] = &[];
    if pos < payload.len() && payload.get(pos) == Some(&0x01) {
        let (_, r1) = read_sdnv(payload, pos + 1)?;
        let (plen, r2) = read_sdnv(payload, r1)?;
        let pend = r2.checked_add(usize::try_from(plen).ok()?)?;
        data_slice = payload.get(r2..pend)?;
        pos = pend;
    }

    let mut t = String::from("bpv6");
    let low_flags = (flags & 0x60) as u8;
    push_if(&mut t, "procflags", low_flags, 0);
    push_bool_if(&mut t, "fragment", (flags & 0x01) != 0, false);
    push_bool_if(&mut t, "admin", (flags & 0x02) != 0, false);
    push_bool_if(&mut t, "dontfrag", (flags & 0x04) != 0, false);
    push_bool_if(&mut t, "custody", (flags & 0x08) != 0, false);
    push_bool_if(&mut t, "singleton", (flags & 0x10) != 0, false);
    let prio = match (flags >> 7) & 0x03 {
        1 => "normal",
        2 => "expedited",
        _ => "bulk",
    };
    push_str_if(&mut t, "priority", prio, "bulk");
    push_if(&mut t, "timestamp", ts, 0);
    push_if(&mut t, "seqno", seq, 0);
    push_if(&mut t, "lifetime", life, 60);
    push_str_if(&mut t, "dict", dict, "dtn");
    if let Ok(s) = core::str::from_utf8(data_slice)
        && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        push_str_if(&mut t, "data", s, "test");
    } else {
        push_bytes_if(&mut t, "hexdata", data_slice, &[]);
    }

    Some(sd(
        Protocol::Bpv6,
        t,
        payload.get(pos..).unwrap_or(&[]).to_vec(),
    ))
}
