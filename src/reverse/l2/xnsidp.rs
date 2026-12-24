//! Xerox Network Systems IDP (XNS) (`xnsidp`) reverse decompiler.
//!
//! Standard: Xerox System Integration Standard XSIS 028112.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `xnsidp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_xnsidp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 30 {
        return None;
    }
    let checksum = c_be_u16(payload, 0)?;
    let length = c_be_u16(payload, 2)?;
    let hops = *payload.get(4)?;
    let pkttype = *payload.get(5)?;
    let dstnet = c_be_u32(payload, 6)?;
    let dh = payload.get(10..16)?;
    let dsthost = [dh[0], dh[1], dh[2], dh[3], dh[4], dh[5]];
    let dstsock = c_be_u16(payload, 16)?;
    let srcnet = c_be_u32(payload, 18)?;
    let sh = payload.get(22..28)?;
    let srchost = [sh[0], sh[1], sh[2], sh[3], sh[4], sh[5]];
    let srcsock = c_be_u16(payload, 28)?;
    let mut tokens = String::from("xnsidp");
    push_hex(&mut tokens, "checksum", u64::from(checksum), 0xFFFF, 4);
    push_if(&mut tokens, "length", length, 30);
    push_if(&mut tokens, "hops", hops, 0);
    push_if(&mut tokens, "pkttype", pkttype, 1);
    push_if(&mut tokens, "dstnet", dstnet, 1);
    push_mac_if(
        &mut tokens,
        "dsthost",
        dsthost,
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
    );
    push_if(&mut tokens, "dstsock", dstsock, 1);
    push_if(&mut tokens, "srcnet", srcnet, 1);
    push_mac_if(
        &mut tokens,
        "srchost",
        srchost,
        [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB],
    );
    push_hex(&mut tokens, "srcsock", u64::from(srcsock), 0x4000, 4);
    Some(ProtocolDissection {
        protocol: Protocol::Xnsidp,
        tokens,
        residual_payload: payload.get(30..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
