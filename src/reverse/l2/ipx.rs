//! Novell Internetwork Packet Exchange (IPX) (`ipx`) reverse decompiler.
//!
//! Standard: Novell IPX Specification / RFC 1234.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `ipx` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ipx(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 30 {
        return None;
    }
    let checksum = c_be_u16(payload, 0)?;
    let length = c_be_u16(payload, 2)?;
    let hops = *payload.get(4)?;
    let pkttype = *payload.get(5)?;
    let dstnet = c_be_u32(payload, 6)?;
    let dn = payload.get(10..16)?;
    let dstnode = [dn[0], dn[1], dn[2], dn[3], dn[4], dn[5]];
    let dstsock = c_be_u16(payload, 16)?;
    let srcnet = c_be_u32(payload, 18)?;
    let sn = payload.get(22..28)?;
    let srcnode = [sn[0], sn[1], sn[2], sn[3], sn[4], sn[5]];
    let srcsock = c_be_u16(payload, 28)?;
    let mut tokens = String::from("ipx");
    push_hex(&mut tokens, "checksum", u64::from(checksum), 0xFFFF, 4);
    push_if(&mut tokens, "length", length, 30);
    push_if(&mut tokens, "hops", hops, 0);
    push_if(&mut tokens, "pkttype", pkttype, 0);
    push_if(&mut tokens, "dstnet", dstnet, 1);
    push_mac_if(
        &mut tokens,
        "dstnode",
        dstnode,
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
    );
    push_hex(&mut tokens, "dstsock", u64::from(dstsock), 0x4000, 4);
    push_if(&mut tokens, "srcnet", srcnet, 1);
    push_mac_if(
        &mut tokens,
        "srcnode",
        srcnode,
        [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB],
    );
    push_hex(&mut tokens, "srcsock", u64::from(srcsock), 0x4000, 4);
    Some(ProtocolDissection {
        protocol: Protocol::Ipx,
        tokens,
        residual_payload: payload.get(30..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
