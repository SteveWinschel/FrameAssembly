//! Banyan VINES Fragmentation Protocol (FRP) (`vinesfrp`) reverse decompiler.
//!
//! Standard: Banyan VINES FRP (IANA IP Proto 83).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `vinesfrp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vinesfrp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 22 {
        return None;
    }
    let seqno = c_be_u16(payload, 0)?;
    let flags = *payload.get(2)?;
    let res = *payload.get(3)?;
    let vipcksum = c_be_u16(payload, 4)?;
    let vipproto = *payload.get(9)?;
    let dstnet = c_be_u32(payload, 10)?;
    let dstsub = c_be_u16(payload, 14)?;
    let srcnet = c_be_u32(payload, 16)?;
    let srcsub = c_be_u16(payload, 20)?;
    let mut tokens = String::from("vinesfrp");
    push_if(&mut tokens, "seqno", seqno, 1);
    push_if(&mut tokens, "flags", flags, 3);
    push_if(&mut tokens, "reserved", res, 0);
    push_hex(&mut tokens, "vipcksum", u64::from(vipcksum), 0xFFFF, 4);
    push_if(&mut tokens, "vipproto", vipproto, 1);
    push_if(&mut tokens, "dstnet", dstnet, 1);
    push_if(&mut tokens, "dstsub", dstsub, 1);
    push_if(&mut tokens, "srcnet", srcnet, 1);
    push_if(&mut tokens, "srcsub", srcsub, 2);
    Some(ProtocolDissection {
        protocol: Protocol::Vinesfrp,
        tokens,
        residual_payload: payload.get(22..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
