//! DTN Bundle Protocol v7 (`bpv7`) reverse decompiler.
//!
//! Standard: RFC 9171 (UDP `4556`, CBOR + CRC-16/X-25).

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::String;

/// Reads a CBOR unsigned argument (`major` checked against expected) from `data` at `off`.
fn read_cbor_arg(data: &[u8], off: usize, expect_major: u8) -> Option<(u64, usize)> {
    let head = *data.get(off)?;
    if (head >> 5) != expect_major {
        return None;
    }
    let add = head & 0x1F;
    if add < 24 {
        Some((u64::from(add), off + 1))
    } else if add == 24 {
        Some((u64::from(*data.get(off + 1)?), off + 2))
    } else if add == 25 {
        let s: [u8; 2] = data.get(off + 1..off + 3)?.try_into().ok()?;
        Some((u64::from(u16::from_be_bytes(s)), off + 3))
    } else if add == 26 {
        let s: [u8; 4] = data.get(off + 1..off + 5)?.try_into().ok()?;
        Some((u64::from(u32::from_be_bytes(s)), off + 5))
    } else if add == 27 {
        let s: [u8; 8] = data.get(off + 1..off + 9)?.try_into().ok()?;
        Some((u64::from_be_bytes(s), off + 9))
    } else {
        None
    }
}

/// Reads an RFC 9171 `ipn:node.svc` CBOR EID tuple.
fn read_ipn_eid(data: &[u8], off: usize) -> Option<(u64, u64, usize)> {
    let (outer, p1) = read_cbor_arg(data, off, 4)?;
    if outer != 2 {
        return None;
    }
    let (scheme, p2) = read_cbor_arg(data, p1, 0)?;
    if scheme != 2 {
        return None;
    }
    let (inner, p3) = read_cbor_arg(data, p2, 4)?;
    if inner != 2 {
        return None;
    }
    let (node, p4) = read_cbor_arg(data, p3, 0)?;
    let (svc, p5) = read_cbor_arg(data, p4, 0)?;
    Some((node, svc, p5))
}

/// Attempts to dissect a `bpv7` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bpv7(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20
        || payload.first() != Some(&0x9F)
        || payload.get(1).is_none_or(|b| (b & 0xE0) != 0x80)
        || payload.get(2) != Some(&0x07)
    {
        return None;
    }

    let (prim_len, p0) = read_cbor_arg(payload, 1, 4)?;
    if !matches!(prim_len, 8 | 9) {
        return None;
    }
    let (ver, p1) = read_cbor_arg(payload, p0, 0)?;
    if ver != 7 {
        return None;
    }
    let (bflags, p2) = read_cbor_arg(payload, p1, 0)?;
    let (crc_type, p3) = read_cbor_arg(payload, p2, 0)?;
    let (dstnode, dstsvc, p4) = read_ipn_eid(payload, p3)?;
    let (srcnode, srcsvc, p5) = read_ipn_eid(payload, p4)?;
    let (repnode, repsvc, p6) = read_ipn_eid(payload, p5)?;
    let (ts_arr, p7) = read_cbor_arg(payload, p6, 4)?;
    if ts_arr != 2 {
        return None;
    }
    let (dtntime, p8) = read_cbor_arg(payload, p7, 0)?;
    let (seqno, p9) = read_cbor_arg(payload, p8, 0)?;
    let (lifetime, mut pos) = read_cbor_arg(payload, p9, 0)?;
    if prim_len == 9 {
        let (clen, cp) = read_cbor_arg(payload, pos, 2)?;
        pos = cp.checked_add(usize::try_from(clen).ok()?)?;
    }

    let mut data_slice: &[u8] = &[];
    if let Some((plen, q0)) = read_cbor_arg(payload, pos, 4)
        && matches!(plen, 5 | 6)
    {
        let (_, q1) = read_cbor_arg(payload, q0, 0)?;
        let (_, q2) = read_cbor_arg(payload, q1, 0)?;
        let (_, q3) = read_cbor_arg(payload, q2, 0)?;
        let (_, q4) = read_cbor_arg(payload, q3, 0)?;
        let (dlen, q5) = read_cbor_arg(payload, q4, 2)?;
        let dend = q5.checked_add(usize::try_from(dlen).ok()?)?;
        data_slice = payload.get(q5..dend)?;
        pos = dend;
        if plen == 6 {
            let (clen, cp) = read_cbor_arg(payload, pos, 2)?;
            pos = cp.checked_add(usize::try_from(clen).ok()?)?;
        }
    }
    if payload.get(pos) != Some(&0xFF) {
        return None;
    }
    let end = pos + 1;

    let mut t = String::from("bpv7");
    push_if(&mut t, "srcnode", srcnode, 1);
    push_if(&mut t, "srcsvc", srcsvc, 1);
    push_if(&mut t, "dstnode", dstnode, 1);
    push_if(&mut t, "dstsvc", dstsvc, 1);
    push_if(&mut t, "reportnode", repnode, 1);
    push_if(&mut t, "reportsvc", repsvc, 1);
    push_if(&mut t, "bundleflags", bflags as u32, 0);
    push_if(&mut t, "dtntime", dtntime, 0);
    push_if(&mut t, "seqno", seqno, 0);
    push_if(&mut t, "lifetime", lifetime, 60);
    let ct = if crc_type == 0 { "none" } else { "crc16" };
    push_str_if(&mut t, "crctype", ct, "crc16");
    if let Ok(s) = core::str::from_utf8(data_slice)
        && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        push_str_if(&mut t, "data", s, "test");
    } else {
        push_bytes_if(&mut t, "hexdata", data_slice, &[]);
    }

    Some(sd(
        Protocol::Bpv7,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
