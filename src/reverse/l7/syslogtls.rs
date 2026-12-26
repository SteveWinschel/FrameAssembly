//! Syslog over TLS (`syslogtls`) reverse decompiler.
//!
//! Standard: RFC 5425 (<https://datatracker.ietf.org/doc/html/rfc5425>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Attempts to dissect a `syslogtls` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_syslogtls(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload == crate::builders::l7::syslogtls::DEFAULT_BODY {
        return Some(ProtocolDissection {
            protocol: Protocol::Syslogtls,
            tokens: String::from("syslogtls"),
            residual_payload: Vec::new(),
            explicit_transport: None,
        });
    }

    // RFC 6587 octet-counted cleartext test mode: `<len> <<pri>>1 - - - - - <msg>`
    if let Ok(text) = core::str::from_utf8(payload)
        && let Some((len_s, rest)) = text.split_once(' ')
        && let Ok(n) = len_s.parse::<usize>()
        && let Some(frame) = rest.get(..n)
        && let Some(after_lt) = frame.strip_prefix('<')
        && let Some((pri_s, after_gt)) = after_lt.split_once(">1 - - - - - ")
        && let Ok(pri) = pri_s.parse::<u8>()
        && pri <= 191
    {
        let mut tokens = String::from("syslogtls");
        push_if(&mut tokens, "pri", pri, 134);
        push_str_if(&mut tokens, "msg", after_gt, "");
        return Some(ProtocolDissection {
            protocol: Protocol::Syslogtls,
            tokens,
            residual_payload: rest.get(n..)?.as_bytes().to_vec(),
            explicit_transport: None,
        });
    }

    if payload.len() < 54 || payload.first() != Some(&0x16) || payload.get(5) != Some(&0x01) {
        return None;
    }
    let rec_ver = c_be_u16(payload, 1)?;
    let rec_len = usize::from(c_be_u16(payload, 3)?);
    let end = 5usize.checked_add(rec_len)?;
    let rec = payload.get(..end)?;
    let hs_ver = c_be_u16(rec, 9)?;
    let sid_len = usize::from(*rec.get(43)?);
    let cs_off = 44usize.checked_add(sid_len)?;
    let cs_len = usize::from(c_be_u16(rec, cs_off)?);
    if cs_len < 2 {
        return None;
    }
    let cipher = c_be_u16(rec, cs_off.checked_add(2)?)?;
    let comp_off = cs_off.checked_add(2)?.checked_add(cs_len)?;
    let comp_len = usize::from(*rec.get(comp_off)?);
    let ext_off = comp_off.checked_add(1)?.checked_add(comp_len)?;
    let ext_len = usize::from(c_be_u16(rec, ext_off)?);
    let exts = rec.get(ext_off.checked_add(2)?..ext_off.checked_add(2)?.checked_add(ext_len)?)?;

    let mut pos = 0usize;
    let mut sni = "";
    let mut alpn = "";
    while pos.checked_add(4).is_some_and(|e| e <= exts.len()) {
        let etype = c_be_u16(exts, pos)?;
        let elen = usize::from(c_be_u16(exts, pos.checked_add(2)?)?);
        let vstart = pos.checked_add(4)?;
        let val = exts.get(vstart..vstart.checked_add(elen)?)?;
        if etype == 0x0000 && val.len() >= 5 {
            let nlen = usize::from(c_be_u16(val, 3)?);
            if let Some(nb) = val.get(5..5usize.checked_add(nlen)?) {
                sni = core::str::from_utf8(nb).ok()?;
            }
        } else if etype == 0x0010 && val.len() >= 3 {
            let alen = usize::from(*val.get(2)?);
            if let Some(ab) = val.get(3..3usize.checked_add(alen)?) {
                alpn = core::str::from_utf8(ab).ok()?;
            }
        }
        pos = vstart.checked_add(elen)?;
    }

    let mut tokens = String::from("syslogtls");
    push_str_if(&mut tokens, "sni", sni, "log.example.test");
    push_str_if(&mut tokens, "alpn", alpn, "syslog");
    push_hex(&mut tokens, "recordversion", u64::from(rec_ver), 0x0301, 4);
    push_hex(
        &mut tokens,
        "handshakeversion",
        u64::from(hs_ver),
        0x0303,
        4,
    );
    push_hex(&mut tokens, "ciphersuite", u64::from(cipher), 0x1301, 4);

    Some(ProtocolDissection {
        protocol: Protocol::Syslogtls,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
