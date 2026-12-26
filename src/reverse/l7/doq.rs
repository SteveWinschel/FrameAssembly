//! DNS over QUIC (DoQ) (`doq`) reverse decompiler.
//!
//! Standard: RFC 9250 (<https://datatracker.ietf.org/doc/html/rfc9250>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Reads a 1-byte length-prefixed UTF-8 string from `buf` at `*off`.
fn read_lstr<'a>(buf: &'a [u8], off: &mut usize) -> Option<&'a str> {
    let len = usize::from(*buf.get(*off)?);
    *off = off.checked_add(1)?;
    let end = off.checked_add(len)?;
    let s = core::str::from_utf8(buf.get(*off..end)?).ok()?;
    *off = end;
    Some(s)
}

/// Attempts to dissect a `doq` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_doq(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 13 || (*payload.first()? & 0xF0) != 0xC0 {
        return None;
    }
    let quicver = c_be_u32(payload, 1)?;
    if quicver != 1 {
        return None;
    }
    let dlen = usize::from(*payload.get(5)?);
    if dlen > 20 {
        return None;
    }
    let dcid = payload.get(6..6usize.checked_add(dlen)?)?;
    let mut off = 6usize.checked_add(dlen)?;
    let slen = usize::from(*payload.get(off)?);
    if slen > 20 {
        return None;
    }
    off = off.checked_add(1)?;
    let scid = payload.get(off..off.checked_add(slen)?)?;
    off = off.checked_add(slen)?;
    if *payload.get(off)? != 0x00 || *payload.get(off.checked_add(1)?)? != 0x04 {
        return None;
    }
    off = off.checked_add(2)?;
    let pktnum = c_be_u32(payload, off)?;
    off = off.checked_add(4)?;

    let mut t = String::from("doq");
    push_bytes_if(&mut t, "dcid", dcid, crate::builders::l7::doq::DEFAULT_DCID);
    push_bytes_if(&mut t, "scid", scid, &[]);
    push_if(&mut t, "pktnum", pktnum, 0);

    if payload.get(off..off.checked_add(4)?) == Some(b"DOQM") {
        let mut moff = off.checked_add(4)?;
        if let Some(sni) = read_lstr(payload, &mut moff)
            && let Some(alpn) = read_lstr(payload, &mut moff)
            && let Some(qname) = read_lstr(payload, &mut moff)
        {
            push_str_if(&mut t, "sni", sni, "");
            push_str_if(&mut t, "alpn", alpn, "doq");
            push_str_if(&mut t, "qname", qname, "");
            off = moff;
        }
    }

    Some(sd(
        Protocol::Doq,
        t,
        payload.get(off..).unwrap_or(&[]).to_vec(),
    ))
}
