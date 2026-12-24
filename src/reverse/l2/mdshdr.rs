//! Cisco MDS Switch Header (MDSHDR) (`mdshdr`) reverse decompiler.
//!
//! Standard: Cisco MDS 9000 Internal Switch Header (0xFCFC).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `mdshdr` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mdshdr(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 56 {
        return None;
    }
    let ver = (*payload.first()? >> 4) & 0x0F;
    let sofbits = *payload.get(1)?;
    let pktlen = c_be_u16(payload, 2)? & 0x0FFF;
    let dstidx = c_be_u16(payload, 8)? & 0x03FF;
    let srcidx = c_be_u16(payload, 10)? & 0x03FF;
    let vsan = c_be_u16(payload, 12)? & 0x0FFF;
    let rctl = *payload.get(16)?;
    let did = (u32::from(*payload.get(17)?) << 16)
        | (u32::from(*payload.get(18)?) << 8)
        | u32::from(*payload.get(19)?);
    let sid = (u32::from(*payload.get(21)?) << 16)
        | (u32::from(*payload.get(22)?) << 8)
        | u32::from(*payload.get(23)?);
    let fctype = *payload.get(24)?;
    let oxid = c_be_u16(payload, 32)?;
    let mut tokens = String::from("mdshdr");
    push_if(&mut tokens, "version", ver, 0);
    push_if(&mut tokens, "sofbits", sofbits, 0);
    if pktlen != 0 && pktlen != 40 {
        push_if(&mut tokens, "pktlen", pktlen, 40);
    }
    push_if(&mut tokens, "dstidx", dstidx, 0);
    push_if(&mut tokens, "srcidx", srcidx, 0);
    if vsan != 0 && vsan != 1 {
        push_if(&mut tokens, "vsan", vsan, 1);
    }
    push_hex(&mut tokens, "rctl", u64::from(rctl), 0x22, 2);
    push_hex(&mut tokens, "did", u64::from(did), 1, 6);
    push_hex(&mut tokens, "sid", u64::from(sid), 2, 6);
    push_if(&mut tokens, "fctype", fctype, 8);
    push_if(&mut tokens, "oxid", oxid, 1);
    Some(ProtocolDissection {
        protocol: Protocol::Mdshdr,
        tokens,
        residual_payload: payload.get(56..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
