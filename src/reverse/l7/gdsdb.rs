//! Firebird SQL Database Remote Protocol (`gdsdb`) reverse decompiler.
//!
//! Standard: Firebird / InterBase Wire Protocol (TCP 3050).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Reads an XDR 4-byte-aligned length-prefixed UTF-8 string bounded by `max_len`.
fn read_xdr_str<'a>(data: &'a [u8], pos: &mut usize, max_len: usize) -> Option<&'a str> {
    let len = usize::try_from(c_be_u32(data, *pos)?).ok()?;
    if len > max_len {
        return None;
    }
    let start = pos.checked_add(4)?;
    let end = start.checked_add(len)?;
    let pad = (4 - (len % 4)) % 4;
    let next = end.checked_add(pad)?;
    if next > data.len() {
        return None;
    }
    let text = core::str::from_utf8(data.get(start..end)?).ok()?;
    if data.get(end..next)?.iter().any(|&b| b != 0) {
        return None;
    }
    *pos = next;
    Some(text)
}

/// Attempts to dissect a `gdsdb` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gdsdb(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let opcode = c_be_u32(payload, 0)?;
    if opcode > 104 {
        return None;
    }
    let protocolver = c_be_u32(payload, 4)?;
    let arch = c_be_u32(payload, 8)?;
    let conntype = c_be_u32(payload, 12)?;

    let mut tokens = String::from("gdsdb");
    push_if(&mut tokens, "opcode", opcode, 3);
    push_if(&mut tokens, "protocolver", protocolver, 10);
    push_if(&mut tokens, "arch", arch, 4);
    push_if(&mut tokens, "conntype", conntype, 2);

    let mut end = 16usize;
    if payload.len() >= 40 {
        let mut pos = 24usize;
        let objhandle = c_be_u32(payload, 16)?;
        let dialect = c_be_u32(payload, 20)?;
        if (1..=3).contains(&dialect)
            && let Some(path) = read_xdr_str(payload, &mut pos, 1024)
            && let Some(username) = read_xdr_str(payload, &mut pos, 1024)
            && let Some(sqltext) = read_xdr_str(payload, &mut pos, 8192)
            && let Some(blen_u32) = c_be_u32(payload, pos)
            && let Ok(blen) = usize::try_from(blen_u32)
            && let Some(bend) = pos.checked_add(4).and_then(|v| v.checked_add(blen))
            && bend <= payload.len()
        {
            let extra = payload.get(pos + 4..bend)?;
            push_if(&mut tokens, "objhandle", objhandle, 0);
            push_str_if(&mut tokens, "path", path, "");
            push_str_if(&mut tokens, "username", username, "");
            push_if(&mut tokens, "dialect", dialect, 3);
            push_str_if(&mut tokens, "sqltext", sqltext, "");
            push_bytes_if(&mut tokens, "body", extra, &[]);
            end = bend;
        }
    }

    let residual = payload.get(end..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Gdsdb, tokens, residual))
}
