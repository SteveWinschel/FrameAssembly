//! NATO ACP 142 P_Mul Reliable Multicast (`pmul`) reverse decompiler.
//!
//! Standard: NATO ACP 142 (P_Mul Protocol for Multicast Transfer).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::pmul::{DEFAULT_CHECKSUM, DEFAULT_DATA};
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `pmul` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pmul(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 || payload.get(4..6)? != [0x01, 0x02] {
        return None;
    }
    let length = c_be_u16(payload, 0)?;
    let end = usize::from(length);
    if end < 16 || payload.len() < end {
        return None;
    }
    let priority = *payload.get(2)?;
    let pdutype = *payload.get(3)?;
    if priority > 7 || pdutype > 6 {
        return None;
    }
    let checksum = c_be_u16(payload, 6)?;
    let seqno = c_be_u16(payload, 8)?;
    let nopdus = c_be_u16(payload, 10)?;
    let msid = c_be_u32(payload, 12)?;
    let data = payload.get(16..end)?;
    let mut t = String::from("pmul");
    push_if(&mut t, "priority", priority, 0);
    push_if(&mut t, "pdutype", pdutype, 0);
    push_hex(
        &mut t,
        "checksum",
        u64::from(checksum),
        u64::from(DEFAULT_CHECKSUM),
        4,
    );
    push_if(&mut t, "seqno", seqno, 1);
    push_if(&mut t, "nopdus", nopdus, 1);
    push_if(&mut t, "msid", msid, 0);
    push_bytes_if(&mut t, "data", data, &DEFAULT_DATA);
    Some(sd(Protocol::Pmul, t, payload.get(end..)?.to_vec()))
}
