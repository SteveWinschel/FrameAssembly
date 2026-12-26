//! DNS over TLS (DoT) (`dot`) reverse decompiler.
//!
//! Standard: RFC 7858 (<https://datatracker.ietf.org/doc/html/rfc7858>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_hex, push_str_if, sd};

/// Reads a 1-byte length-prefixed UTF-8 string from `buf` at `*off`.
fn read_lstr<'a>(buf: &'a [u8], off: &mut usize) -> Option<&'a str> {
    let len = usize::from(*buf.get(*off)?);
    *off = off.checked_add(1)?;
    let end = off.checked_add(len)?;
    let s = core::str::from_utf8(buf.get(*off..end)?).ok()?;
    *off = end;
    Some(s)
}

/// Attempts to dissect a `dot` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dot(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 48 || *payload.first()? != 0x16 || *payload.get(5)? != 0x01 {
        return None;
    }
    let recver = c_be_u16(payload, 1)?;
    let rec_len = usize::from(c_be_u16(payload, 3)?);
    let mut rec_end = 5usize.checked_add(rec_len)?;
    if rec_end > payload.len() {
        return None;
    }
    let hs_len = usize::try_from(c_be_u32(payload, 5)? & 0x00FF_FFFF).ok()?;
    if hs_len.checked_add(4)? > rec_len {
        return None;
    }
    let hsver = c_be_u16(payload, 9)?;
    let random = payload.get(11..43)?;
    let sid_len = usize::from(*payload.get(43)?);
    let mut off = 44usize.checked_add(sid_len)?;
    let cs_len = usize::from(c_be_u16(payload, off)?);
    if cs_len < 2 || cs_len % 2 != 0 {
        return None;
    }
    off = off.checked_add(2)?;
    let ciphersuite = c_be_u16(payload, off)?;
    off = off.checked_add(cs_len)?;
    let comp_len = usize::from(*payload.get(off)?);
    off = off.checked_add(1)?.checked_add(comp_len)?;
    let ext_len = usize::from(c_be_u16(payload, off)?);
    off = off.checked_add(2)?;
    let ext_end = off.checked_add(ext_len)?;
    if ext_end > rec_end {
        return None;
    }

    let mut sni: Option<&str> = None;
    let mut alpn: Option<&str> = None;
    let mut count = 0usize;
    while off < ext_end && count < 32 {
        count += 1;
        let etype = c_be_u16(payload, off)?;
        let elen = usize::from(c_be_u16(payload, off.checked_add(2)?)?);
        let estart = off.checked_add(4)?;
        let eend = estart.checked_add(elen)?;
        let eval = payload.get(estart..eend)?;
        if etype == 0x0000
            && eval.len() >= 5
            && *eval.get(2)? == 0x00
            && let Some(nlen) = c_be_u16(eval, 3)
            && let Some(nb) = eval.get(5..5usize.checked_add(usize::from(nlen))?)
        {
            sni = core::str::from_utf8(nb).ok();
        } else if etype == 0x0010
            && eval.len() >= 3
            && let Some(&alen) = eval.get(2)
            && let Some(ab) = eval.get(3..3usize.checked_add(usize::from(alen))?)
        {
            alpn = core::str::from_utf8(ab).ok();
        }
        off = eend;
    }

    // Guard TCP 853 so generic TLS without DoT ALPN is not misclassified as `dot`.
    let alpn_val = alpn?;
    if alpn_val != crate::builders::l7::dot::DEFAULT_ALPN
        && random != crate::builders::l7::dot::DEFAULT_RANDOM
    {
        return None;
    }

    let mut t = String::from("dot");
    push_hex(&mut t, "recordversion", u64::from(recver), 0x0301, 4);
    push_hex(&mut t, "handshakeversion", u64::from(hsver), 0x0303, 4);
    push_hex(&mut t, "ciphersuite", u64::from(ciphersuite), 0x1301, 4);
    if let Some(s) = sni {
        push_str_if(&mut t, "sni", s, crate::builders::l7::dot::DEFAULT_SNI);
    }
    push_str_if(
        &mut t,
        "alpn",
        alpn_val,
        crate::builders::l7::dot::DEFAULT_ALPN,
    );

    if payload.get(rec_end..rec_end.checked_add(4)?) == Some(b"DOTQ") {
        let mut qoff = rec_end.checked_add(4)?;
        if let Some(qname) = read_lstr(payload, &mut qoff)
            && let Some(qtype) = read_lstr(payload, &mut qoff)
        {
            push_str_if(&mut t, "qname", qname, "");
            push_str_if(&mut t, "qtype", qtype, "A");
            rec_end = qoff;
        }
    }

    Some(sd(
        Protocol::Dot,
        t,
        payload.get(rec_end..).unwrap_or(&[]).to_vec(),
    ))
}
