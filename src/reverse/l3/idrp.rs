//! Inter-Domain Routing Protocol (ISO/IEC 10747 IDRP) (`idrp`) reverse decompiler.
//!
//! Standard: ISO/IEC 10747:1993 (IANA 45).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `idrp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_idrp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 29 {
        return None;
    }
    let pid = *payload.first()?;
    let pdulen = c_be_u16(payload, 1)?;
    let pdutype = *payload.get(3)?;
    let seqnum = c_be_u32(payload, 4)?;
    let acknum32 = c_be_u32(payload, 8)?;
    let coffset = *payload.get(12)?;
    let validation = payload.get(13..29)?;
    let mut tokens = String::from("idrp");
    push_if(&mut tokens, "pid", pid, 0x85);
    push_if(&mut tokens, "pdulen", pdulen, 29);
    push_if(&mut tokens, "pdutype", pdutype, 1);
    push_if(&mut tokens, "seqnum", seqnum, 0);
    push_if(&mut tokens, "acknum32", acknum32, 0);
    push_if(&mut tokens, "coffset", coffset, 0);
    push_bytes_if(&mut tokens, "validation", validation, &[0u8; 16]);
    Some(ProtocolDissection {
        protocol: Protocol::Idrp,
        tokens,
        residual_payload: payload.get(29..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
