//! AppleTalk Datagram Delivery Protocol (DDP) (`ddp`) reverse decompiler.
//!
//! Standard: Inside AppleTalk (2nd Ed.) Ch. 4.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `ddp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ddp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 21
        || payload.get(..8) != Some(&[0xAA, 0xAA, 0x03, 0x08, 0x00, 0x07, 0x80, 0x9B])
    {
        return None;
    }
    let hl = c_be_u16(payload, 8)?;
    let hops = ((hl >> 10) & 0x0F) as u8;
    let length = hl & 0x03FF;
    let checksum = c_be_u16(payload, 10)?;
    let dstnet = c_be_u16(payload, 12)?;
    let srcnet = c_be_u16(payload, 14)?;
    let dstnode = *payload.get(16)?;
    let srcnode = *payload.get(17)?;
    let dstsock = *payload.get(18)?;
    let srcsock = *payload.get(19)?;
    let ddptype = *payload.get(20)?;
    let mut tokens = String::from("ddp");
    push_if(&mut tokens, "hops", hops, 0);
    push_if(&mut tokens, "length", length, 16);
    push_hex(&mut tokens, "checksum", u64::from(checksum), 0, 4);
    push_if(&mut tokens, "dstnet", dstnet, 1);
    push_if(&mut tokens, "srcnet", srcnet, 1);
    push_if(&mut tokens, "dstnode", dstnode, 2);
    push_if(&mut tokens, "srcnode", srcnode, 1);
    push_if(&mut tokens, "dstsock", dstsock, 128);
    push_if(&mut tokens, "srcsock", srcsock, 128);
    push_if(&mut tokens, "ddptype", ddptype, 11);
    let consumed = 24usize.min(payload.len());
    Some(ProtocolDissection {
        protocol: Protocol::Ddp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
