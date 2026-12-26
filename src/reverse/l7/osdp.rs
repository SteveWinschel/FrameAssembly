//! Open Supervised Device Protocol (SIA OSDP v2.2) (`osdp`) reverse decompiler.
//!
//! Standard: SIA OSDP v2.2 / IEC 60839-11-5 (<https://www.securityindustry.org/industry-standards/osdp/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::osdp::{cksum8_osdp, crc16_osdp};
use crate::reverse::carriers::{c_le_u16, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `osdp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_osdp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 7 {
        return None;
    }
    let som = *payload.first()?;
    if som != 0x53 {
        return None;
    }
    let addr = *payload.get(1)?;
    let pktlen = c_le_u16(payload, 2)?;
    let end = usize::from(pktlen);
    if end < 7 || payload.len() < end {
        return None;
    }
    let ctrl = *payload.get(4)?;
    let seqno = ctrl & 0x03;
    let usecrc = (ctrl & 0x04) != 0;
    let scb = (ctrl & 0x08) != 0;
    let chk_len = if usecrc { 2usize } else { 1usize };
    let body_end = end.checked_sub(chk_len)?;
    let mut pos = 5usize;
    if scb {
        let scb_len = usize::from(*payload.get(pos)?);
        if scb_len < 2 {
            return None;
        }
        pos = pos.checked_add(scb_len)?;
    }
    if pos >= body_end {
        return None;
    }
    let cmd = *payload.get(pos)?;
    let cmddata = payload.get(pos.checked_add(1)?..body_end)?;
    let checked_region = payload.get(..body_end)?;
    let mut t = String::from("osdp");
    push_if(&mut t, "addr", addr, 0);
    push_if(&mut t, "seqno", seqno, 0);
    push_bool_if(&mut t, "usecrc", usecrc, true);
    push_bool_if(&mut t, "scb", scb, false);
    push_hex(&mut t, "cmd", u64::from(cmd), 0x60, 2);
    push_bytes_if(&mut t, "cmddata", cmddata, &[]);
    if usecrc {
        let wire_crc = c_le_u16(payload, body_end)?;
        let calc = crc16_osdp(checked_region);
        push_hex(&mut t, "checkval", u64::from(wire_crc), u64::from(calc), 4);
    } else {
        let wire_ck = *payload.get(body_end)?;
        let calc = cksum8_osdp(checked_region);
        push_hex(&mut t, "checkval", u64::from(wire_ck), u64::from(calc), 2);
    }
    Some(sd(Protocol::Osdp, t, payload.get(end..)?.to_vec()))
}
