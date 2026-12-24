//! ClickHouse Native TCP Protocol (`clickhouse`) reverse decompiler.
//!
//! Standard: ClickHouse Native Protocol Docs (<https://clickhouse.com/docs/en/native-protocol/basics>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Reads a bounded unsigned LEB128 varuint, returning `(value, next_offset)`.
fn read_varuint(data: &[u8], off: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    let mut pos = off;
    for _ in 0..9 {
        let byte = *data.get(pos)?;
        pos += 1;
        val |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Some((val, pos));
        }
        shift += 7;
    }
    None
}

/// Reads a varuint-length-prefixed UTF-8 string, returning `(str_slice, next_offset)`.
fn read_ch_str(data: &[u8], off: usize) -> Option<(&str, usize)> {
    let (len, start) = read_varuint(data, off)?;
    let end = start.checked_add(usize::try_from(len).ok()?)?;
    Some((core::str::from_utf8(data.get(start..end)?).ok()?, end))
}

/// Attempts to dissect a `clickhouse` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_clickhouse(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.is_empty() {
        return None;
    }
    let mut t = String::from("clickhouse");
    match payload[0] {
        // Client Hello (strictly guarded on TCP 9000).
        0x00 if payload.len() >= 2 && payload[1] < 64 => {
            let (clientname, p1) = read_ch_str(payload, 1)?;
            let (vermajor, p2) = read_varuint(payload, p1)?;
            let (verminor, p3) = read_varuint(payload, p2)?;
            let (revision, p4) = read_varuint(payload, p3)?;
            let (database, p5) = read_ch_str(payload, p4)?;
            let (user, p6) = read_ch_str(payload, p5)?;
            let (password, end) = read_ch_str(payload, p6)?;
            push_str_if(&mut t, "clientname", clientname, "clickhouse");
            push_if(&mut t, "vermajor", u8::try_from(vermajor).ok()?, 23);
            push_if(&mut t, "verminor", u8::try_from(verminor).ok()?, 8);
            push_if(
                &mut t,
                "revision",
                u32::try_from(revision).ok()?,
                crate::builders::l7::clickhouse::DEFAULT_REVISION,
            );
            push_str_if(&mut t, "database", database, "default");
            push_str_if(&mut t, "user", user, "default");
            push_str_if(&mut t, "password", password, "");
            Some(sd(
                Protocol::Clickhouse,
                t,
                payload.get(end..).unwrap_or(&[]).to_vec(),
            ))
        }
        // Client Query with empty query_id (byte[1] == 0x00, disjoint from fcgi byte[1] in 1..=11).
        0x01 if payload.len() >= 6
            && payload[1] == 0x00
            && payload[2] == 0x00
            && payload[3] == 0x00
            && payload[4] == 0x02
            && payload[5] == 0x00 =>
        {
            let (sql, end) = read_ch_str(payload, 6)?;
            push_if(&mut t, "pktcode", 1u8, 0);
            push_str_if(&mut t, "sql", sql, "");
            Some(sd(
                Protocol::Clickhouse,
                t,
                payload.get(end..).unwrap_or(&[]).to_vec(),
            ))
        }
        // Client Ping (exact 1 byte, disjoint from fcgi and s101).
        0x04 if payload.len() == 1 => {
            push_if(&mut t, "pktcode", 4u8, 0);
            Some(sd(Protocol::Clickhouse, t, alloc::vec::Vec::new()))
        }
        _ => None,
    }
}
