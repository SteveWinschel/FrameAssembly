//! RMCP Security-Extensions Protocol (RSP) (`rsp`) reverse decompiler.
//!
//! Standard: DMTF Alert Standard Format (ASF) 2.0 RSP (UDP 664, Wireshark packet-rmcp.c).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l7::rsp::DEFAULT_DATA;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `rsp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rsp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 || payload.get(..4)? != [0x06, 0x00, 0xFF, 0x07] {
        return None;
    }
    let sessionid = c_be_u32(payload, 4)?;
    let sequence = c_be_u32(payload, 8)?;
    let data = payload.get(12..)?;
    let mut t = String::from("rsp");
    push_if(&mut t, "sessionid", sessionid, 0);
    push_if(&mut t, "sequence", sequence, 0);
    push_bytes_if(&mut t, "data", data, &DEFAULT_DATA);
    Some(sd(Protocol::Rsp, t, Vec::new()))
}
