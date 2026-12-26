//! RADIUS over TLS (RadSec) (`radsec`) reverse decompiler.
//!
//! Standard: RFC 6614 (<https://datatracker.ietf.org/doc/html/rfc6614>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_hex, push_str_if, sd};

/// Attempts to dissect a `radsec` TLS ClientHello payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_radsec(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 48 || *payload.first()? != 0x16 {
        return None;
    }
    let rec_ver = c_be_u16(payload, 1)?;
    let rec_len = usize::from(c_be_u16(payload, 3)?);
    let rec_end = 5usize.checked_add(rec_len)?;
    let rec = payload.get(5..rec_end)?;
    if *rec.first()? != 0x01 || rec.len() < 42 {
        return None;
    }
    let hs_len = (usize::from(*rec.get(1)?) << 16)
        | (usize::from(*rec.get(2)?) << 8)
        | usize::from(*rec.get(3)?);
    if hs_len.checked_add(4)? != rec.len() {
        return None;
    }
    let ch = rec.get(4..)?;
    let hs_ver = c_be_u16(ch, 0)?;
    let sid_len = usize::from(*ch.get(34)?);
    let cs_off = 35usize.checked_add(sid_len)?;
    let cs_len = usize::from(c_be_u16(ch, cs_off)?);
    if cs_len < 2 || cs_len % 2 != 0 {
        return None;
    }
    let ciphersuite = c_be_u16(ch, cs_off.checked_add(2)?)?;
    let comp_off = cs_off.checked_add(2)?.checked_add(cs_len)?;
    let comp_len = usize::from(*ch.get(comp_off)?);
    let ext_len_off = comp_off.checked_add(1)?.checked_add(comp_len)?;
    let ext_total = usize::from(c_be_u16(ch, ext_len_off)?);
    let mut pos = ext_len_off.checked_add(2)?;
    let ext_end = pos.checked_add(ext_total)?;
    if ext_end > ch.len() {
        return None;
    }
    let mut sni: Option<&str> = None;
    let mut alpn: Option<&str> = None;
    let mut iters = 0usize;
    while pos < ext_end {
        if iters >= 32 {
            return None;
        }
        iters += 1;
        let etype = c_be_u16(ch, pos)?;
        let elen = usize::from(c_be_u16(ch, pos.checked_add(2)?)?);
        let edata_start = pos.checked_add(4)?;
        let edata_end = edata_start.checked_add(elen)?;
        if edata_end > ext_end {
            return None;
        }
        let edata = ch.get(edata_start..edata_end)?;
        if etype == 0x0000 && edata.len() >= 5 {
            let nlen = usize::from(c_be_u16(edata, 3)?);
            let name = is_printable_ascii_str(edata.get(5..5usize.checked_add(nlen)?)?)?;
            sni = Some(name);
        } else if etype == 0x0010 && edata.len() >= 4 {
            let plen = usize::from(*edata.get(2)?);
            let proto = is_printable_ascii_str(edata.get(3..3usize.checked_add(plen)?)?)?;
            alpn = Some(proto);
        }
        pos = edata_end;
    }
    let mut t = String::from("radsec");
    if let Some(s) = sni {
        push_str_if(&mut t, "sni", s, "aaa.example.test");
    }
    if let Some(a) = alpn {
        push_str_if(&mut t, "alpn", a, "radius/tls");
    }
    push_hex(&mut t, "recordversion", u64::from(rec_ver), 0x0301, 4);
    push_hex(&mut t, "handshakeversion", u64::from(hs_ver), 0x0303, 4);
    push_hex(&mut t, "ciphersuite", u64::from(ciphersuite), 0x1301, 4);
    Some(sd(Protocol::Radsec, t, payload.get(rec_end..)?.to_vec()))
}
