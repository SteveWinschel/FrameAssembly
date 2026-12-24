//! DEC Local Area Transport (LAT) (`declat`) reverse decompiler.
//!
//! Standard: DEC LAT Protocol Specification v5.2.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_le_u16, push_bool_if};
use crate::reverse::push_if;
use alloc::string::String;

/// Attempts to dissect a `declat` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_declat(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let b0 = *payload.first()?;
    let msgtype = (b0 >> 2) & 0x0F;
    let rrf = (b0 & 0x02) != 0;
    let master = (b0 & 0x01) != 0;
    let numslots = *payload.get(1)?;
    let dstconn = c_le_u16(payload, 2)?;
    let srcconn = c_le_u16(payload, 4)?;
    let nextseq = *payload.get(6)?;
    let ackseq = *payload.get(7)?;
    let mut tokens = String::from("declat");
    push_if(&mut tokens, "msgtype", msgtype, 0);
    push_bool_if(&mut tokens, "rrf", rrf, false);
    push_bool_if(&mut tokens, "master", master, false);
    push_if(&mut tokens, "numslots", numslots, 0);
    push_if(&mut tokens, "dstconn", dstconn, 0);
    push_if(&mut tokens, "srcconn", srcconn, 0);
    push_if(&mut tokens, "nextseq", nextseq, 0);
    push_if(&mut tokens, "ackseq", ackseq, 0);
    let consumed = 46usize.min(payload.len());
    Some(ProtocolDissection {
        protocol: Protocol::Declat,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
