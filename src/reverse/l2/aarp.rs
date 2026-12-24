//! AppleTalk Address Resolution Protocol (AARP) (`aarp`) reverse decompiler.
//!
//! Standard: Inside AppleTalk (2nd Ed.) Ch. 3.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `aarp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_aarp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 28 {
        return None;
    }
    let hwtype = c_be_u16(payload, 0)?;
    let prototype = c_be_u16(payload, 2)?;
    let hwlen = *payload.get(4)?;
    let protolen = *payload.get(5)?;
    let opcode = c_be_u16(payload, 6)?;
    let sh = payload.get(8..14)?;
    let srchw = [sh[0], sh[1], sh[2], sh[3], sh[4], sh[5]];
    let srcnet = c_be_u16(payload, 15)?;
    let srcnode = *payload.get(17)?;
    let dh = payload.get(18..24)?;
    let dsthw = [dh[0], dh[1], dh[2], dh[3], dh[4], dh[5]];
    let dstnet = c_be_u16(payload, 25)?;
    let dstnode = *payload.get(27)?;
    let mut tokens = String::from("aarp");
    push_if(&mut tokens, "hwtype", hwtype, 1);
    push_hex(&mut tokens, "prototype", u64::from(prototype), 0x809B, 4);
    push_if(&mut tokens, "hwlen", hwlen, 6);
    push_if(&mut tokens, "protolen", protolen, 4);
    push_if(&mut tokens, "opcode", opcode, 1);
    push_mac_if(
        &mut tokens,
        "srchw",
        srchw,
        [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB],
    );
    push_if(&mut tokens, "srcnet", srcnet, 1);
    push_if(&mut tokens, "srcnode", srcnode, 1);
    push_mac_if(&mut tokens, "dsthw", dsthw, [0; 6]);
    push_if(&mut tokens, "dstnet", dstnet, 1);
    push_if(&mut tokens, "dstnode", dstnode, 2);
    Some(ProtocolDissection {
        protocol: Protocol::Aarp,
        tokens,
        residual_payload: payload.get(28..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
