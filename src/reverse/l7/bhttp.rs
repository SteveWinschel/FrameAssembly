//! RFC 9292 Binary HTTP (`bhttp`) reverse decompiler.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::split_crlf_headers;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Decodes a QUIC/BHTTP varint from `buf`, returning `(value, consumed)`.
pub(crate) fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let b0 = *buf.first()?;
    let len = 1usize << (b0 >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(b0 & 0x3F);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

/// Reads a varint-length-prefixed UTF-8 string from `buf`.
fn read_lv_str(buf: &[u8]) -> Option<(&str, &[u8])> {
    let (len, used) = read_varint(buf)?;
    let end = used.checked_add(usize::try_from(len).ok()?)?;
    let s = core::str::from_utf8(buf.get(used..end)?).ok()?;
    Some((s, buf.get(end..)?))
}

/// Dissects HTTP `Content-Type: message/bhttp` messages.
pub(crate) fn dissect_bhttp(payload: &[u8]) -> Option<ProtocolDissection> {
    let (hdrs, body) = split_crlf_headers(payload)?;
    if !hdrs.contains("Content-Type: message/bhttp") {
        return None;
    }
    let indicator = *body.first()?;
    let indet = matches!(indicator, 0x02 | 0x03);
    let resp = matches!(indicator, 0x01 | 0x03);
    let mut t = String::from("bhttp");
    if indet {
        t.push_str(" indeterminate");
    }
    if resp {
        t.push_str(" response");
        let (status, used) = read_varint(body.get(1..)?)?;
        push_if(&mut t, "status", status, 200);
        let rest = body.get(1 + used..)?.strip_prefix(&[0x00, 0x00])?;
        return Some(sd(Protocol::Bhttp, t, rest.to_vec()));
    }
    let (method, r1) = read_lv_str(body.get(1..)?)?;
    let (scheme, r2) = read_lv_str(r1)?;
    let (authority, r3) = read_lv_str(r2)?;
    let (path, r4) = read_lv_str(r3)?;
    let residual = r4.strip_prefix(&[0x00, 0x00, 0x00])?;
    push_str_if(&mut t, "method", method, "GET");
    push_str_if(&mut t, "scheme", scheme, "https");
    push_str_if(&mut t, "authority", authority, "example.com");
    push_str_if(&mut t, "path", path, "/hello.txt");
    Some(sd(Protocol::Bhttp, t, residual.to_vec()))
}
