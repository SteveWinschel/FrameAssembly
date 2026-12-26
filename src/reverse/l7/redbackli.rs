//! Redback Lawful Intercept (`redbackli`) reverse decompiler.
//!
//! Standard: Redback/Ericsson SmartEdge Lawful Intercept AVP header (Wireshark packet-redbackli.c).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l7::redbackli::DEFAULT_DATA;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `redbackli` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_redbackli(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let avptype = *payload.first()?;
    let avplen = *payload.get(1)?;
    let mut t = String::from("redbackli");
    push_if(&mut t, "avptype", avptype, 1);
    let data = if avplen == 13 && payload.len() >= 16 && *payload.get(3)? == 0 {
        let dir = *payload.get(2)?;
        let seqno = c_be_u32(payload, 4)?;
        let liid = c_be_u32(payload, 8)?;
        let sessid = c_be_u32(payload, 12)?;
        push_if(&mut t, "dir", dir, 0);
        push_if(&mut t, "seqno", seqno, 0);
        push_if(&mut t, "liid", liid, 0);
        push_if(&mut t, "sessid", sessid, 0);
        payload.get(16..)?
    } else if avplen == 0 && payload.get(2..4)? == [0x00, 0x00] {
        payload.get(4..)?
    } else {
        return None;
    };
    push_bytes_if(&mut t, "data", data, DEFAULT_DATA);
    Some(sd(Protocol::Redbackli, t, Vec::new()))
}
