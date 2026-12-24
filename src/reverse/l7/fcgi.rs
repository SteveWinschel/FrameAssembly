//! FastCGI Web Server Protocol (`fcgi`) reverse decompiler.
//!
//! Standard: FastCGI Specification v1.0 (TCP 9000).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `fcgi` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fcgi(payload: &[u8]) -> Option<ProtocolDissection> {
    // Disjoint from s101 (BOF 0xFE) and clickhouse on TCP 9000.
    if payload.len() < 8 || payload[0] != 1 || !(1..=11).contains(&payload[1]) || payload[7] != 0 {
        return None;
    }
    let version = payload[0];
    let rectype = payload[1];
    let reqid = c_be_u16(payload, 2)?;
    let contentlen = c_be_u16(payload, 4)?;
    let paddinglen = payload[6];
    let reserved = payload[7];
    let content_end = 8usize.checked_add(usize::from(contentlen))?;
    let total_end = content_end.checked_add(usize::from(paddinglen))?;
    if total_end > payload.len() {
        return None;
    }
    let body = payload.get(8..content_end)?;

    let mut t = String::from("fcgi");
    push_if(&mut t, "version", version, 1);
    push_if(&mut t, "rectype", rectype, 5);
    push_if(&mut t, "reqid", reqid, 1);
    push_if(&mut t, "paddinglen", paddinglen, 0);
    push_if(&mut t, "reserved", reserved, 0);
    push_bytes_if(&mut t, "body", body, &[]);
    Some(sd(
        Protocol::Fcgi,
        t,
        payload.get(total_end..).unwrap_or(&[]).to_vec(),
    ))
}
