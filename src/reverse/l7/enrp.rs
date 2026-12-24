//! Endpoint Handlespace Redundancy Protocol (`enrp`) reverse decompiler.
//!
//! Standard: RFC 5353 (RSerPool ENRP).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_ip_if, sd};

/// Attempts to dissect an `enrp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_enrp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let msgtype = *payload.first()?;
    if !(1..=10).contains(&msgtype) {
        return None;
    }
    let flags_byte = *payload.get(1)?;
    let replyreq = (flags_byte & 0x01) != 0;
    let flags = flags_byte & !0x01;
    let msg_len = usize::from(c_be_u16(payload, 2)?);
    if msg_len < 12 || msg_len > payload.len() {
        return None;
    }
    let senderid = c_be_u32(payload, 4)?;
    let receiverid = c_be_u32(payload, 8)?;

    let mut paramtype = 0u16;
    let mut ipv4addr = Ipv4Addr::new(0, 0, 0, 0);
    let mut transportport = 0u16;
    let mut transportuse = 0u16;
    let mut causecode = 0u16;
    let mut causeinfo: &[u8] = &[];

    let mut pos = 12usize;
    let mut count = 0usize;
    while pos + 4 <= msg_len && count < 64 {
        let t = c_be_u16(payload, pos)?;
        let l = usize::from(c_be_u16(payload, pos + 2)?);
        if l < 4 {
            break;
        }
        let end = pos.checked_add(l)?;
        if end > msg_len {
            break;
        }
        let val = payload.get(pos + 4..end)?;
        match t {
            0x0001 if val.len() >= 4 => {
                let octets: [u8; 4] = val.get(0..4)?.try_into().ok()?;
                ipv4addr = Ipv4Addr::from(octets);
            }
            0x0004 if val.len() >= 4 => {
                transportport = c_be_u16(val, 0)?;
                transportuse = c_be_u16(val, 2)?;
            }
            0x0008 if val.len() >= 4 => {
                causecode = c_be_u16(val, 0)?;
                let ilen = usize::from(c_be_u16(val, 2)?);
                if 4usize.checked_add(ilen)? <= val.len() {
                    causeinfo = val.get(4..4 + ilen)?;
                }
            }
            other => {
                paramtype = other;
            }
        }
        let pad = (4 - (l % 4)) % 4;
        pos = end.checked_add(pad)?;
        count += 1;
    }

    let mut tokens = String::from("enrp");
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_hex(&mut tokens, "flags", u64::from(flags), 0, 2);
    push_bool_if(&mut tokens, "replyreq", replyreq, false);
    push_if(&mut tokens, "senderid", senderid, 1);
    push_if(&mut tokens, "receiverid", receiverid, 2);
    push_hex(&mut tokens, "paramtype", u64::from(paramtype), 0, 4);
    push_ip_if(&mut tokens, "ipv4addr", ipv4addr, Ipv4Addr::new(0, 0, 0, 0));
    push_if(&mut tokens, "transportport", transportport, 0);
    push_if(&mut tokens, "transportuse", transportuse, 0);
    push_if(&mut tokens, "causecode", causecode, 0);
    push_bytes_if(&mut tokens, "causeinfo", causeinfo, &[]);

    let residual = payload.get(msg_len..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Enrp, tokens, residual))
}
