//! CCSDS File Delivery Protocol (`cfdp`) reverse decompiler.
//!
//! Standard: CCSDS 727.0-B-5 File Delivery Protocol (CFDP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Reads an unsigned big-endian integer of `width` bytes (1..=8) from `buf` at `*off`.
fn read_be_sized(buf: &[u8], off: &mut usize, width: usize) -> Option<u64> {
    if !(1..=8).contains(&width) {
        return None;
    }
    let end = off.checked_add(width)?;
    let bytes = buf.get(*off..end)?;
    let mut val = 0u64;
    for &b in bytes {
        val = (val << 8) | u64::from(b);
    }
    *off = end;
    Some(val)
}

/// Attempts to dissect a `cfdp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cfdp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 7 {
        return None;
    }
    let b0 = *payload.first()?;
    let version = (b0 >> 5) & 0x07;
    let pdutype = (b0 >> 4) & 0x01;
    let direction = (b0 >> 3) & 0x01;
    let transmode = (b0 >> 2) & 0x01;
    let crcflag = (b0 & 0x02) != 0;
    let pdulen = usize::from(c_be_u16(payload, 1)?);
    let b3 = *payload.get(3)?;
    let entity_len = usize::from((b3 >> 4) & 0x07) + 1;
    let txseq_len = usize::from(b3 & 0x07) + 1;
    let mut off = 4usize;
    let srcentity = read_be_sized(payload, &mut off, entity_len)?;
    let txseq = read_be_sized(payload, &mut off, txseq_len)?;
    let dstentity = read_be_sized(payload, &mut off, entity_len)?;
    let end = off.checked_add(pdulen)?;
    let data = payload.get(off..end)?;

    let mut t = String::from("cfdp");
    push_if(&mut t, "version", version, 0);
    push_if(&mut t, "pdutype", pdutype, 0);
    push_if(&mut t, "direction", direction, 0);
    push_if(&mut t, "transmode", transmode, 0);
    push_bool_if(&mut t, "crcflag", crcflag, false);
    let def_pdulen = (if pdutype == 0 { 10usize } else { 0 }) + if crcflag { 2 } else { 0 };
    push_if(&mut t, "pdulen", pdulen, def_pdulen);
    push_if(&mut t, "srcentity", srcentity, 1);
    push_if(&mut t, "dstentity", dstentity, 2);
    push_if(&mut t, "txseq", txseq, 1);
    if pdutype == 0
        && let Some(&directive) = data.first()
    {
        push_if(&mut t, "directive", directive, 4);
    }

    Some(sd(
        Protocol::Cfdp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
