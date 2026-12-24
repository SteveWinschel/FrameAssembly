//! Internet Stream Protocol Version 2 (ST2) (`st2`) reverse decompiler.
//!
//! Standard: RFC 1819 (IANA 5).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `st2` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_st2(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let b0 = *payload.first()?;
    let version = (b0 >> 4) & 0x0F;
    let stype = b0 & 0x0F;
    let priority = *payload.get(1)?;
    let totlen = c_be_u16(payload, 2)?;
    let sid = c_be_u32(payload, 4)?;
    let hdrcksum = c_be_u32(payload, 8)?;
    let mut tokens = String::from("st2");
    push_if(&mut tokens, "version", version, 2);
    push_if(&mut tokens, "stype", stype, 0);
    push_if(&mut tokens, "priority", priority, 0);
    push_if(&mut tokens, "totlen", totlen, 12);
    push_if(&mut tokens, "sid", sid, 1);
    push_if(&mut tokens, "hdrcksum", hdrcksum, 0);
    Some(ProtocolDissection {
        protocol: Protocol::St2,
        tokens,
        residual_payload: payload.get(12..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
