//! Performance Co-Pilot Daemon (PCP pmcd) (`pmcd`) reverse decompiler.
//!
//! Standard: Performance Co-Pilot PDU Wire Protocol (TCP `44321`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Formats a PCP `pmcd` PDU type `u32`.
fn pdutype_name(val: u32) -> String {
    match val {
        0x7000 => String::from("error"),
        0x7001 => String::from("result"),
        0x7002 => String::from("profile"),
        0x7003 => String::from("fetch"),
        0x7004 => String::from("descreq"),
        0x7005 => String::from("desc"),
        0x7006 => String::from("instancereq"),
        0x7007 => String::from("instance"),
        0x7008 => String::from("textreq"),
        0x7009 => String::from("text"),
        0x700C => String::from("creds"),
        other => other.to_string(),
    }
}

/// Attempts to dissect a `pmcd` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pmcd(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let total_len = usize::try_from(c_be_u32(payload, 0)?).ok()?;
    let pdutype = c_be_u32(payload, 4)?;
    if total_len < 12 || total_len > payload.len() || !(0x7000..=0x7014).contains(&pdutype) {
        return None;
    }
    let fromid = c_be_u32(payload, 8)?;
    let body = payload.get(12..total_len)?;

    let mut t = String::from("pmcd");
    let pn = pdutype_name(pdutype);
    push_str_if(&mut t, "pdutype", &pn, "descreq");
    push_if(&mut t, "fromid", fromid, 0);

    if pdutype == 0x7000 && body.len() == 4 {
        let err = c_be_u32(body, 0)? as i32;
        push_if(&mut t, "errorcode", err, -12361);
    } else if pdutype == 0x700C && body.len() == 8 {
        push_if(&mut t, "credcount", c_be_u32(body, 0)?, 1);
        push_if(&mut t, "credtype", *body.get(4)?, 0);
        push_if(&mut t, "credver", *body.get(5)?, 0);
        push_if(&mut t, "features", c_be_u16(body, 6)?, 0);
    } else if body.len() == 4 {
        push_if(&mut t, "pmid", c_be_u32(body, 0)?, 4_194_305);
    } else {
        push_bytes_if(&mut t, "data", body, &[]);
    }

    Some(sd(
        Protocol::Pmcd,
        t,
        payload.get(total_len..).unwrap_or(&[]).to_vec(),
    ))
}
