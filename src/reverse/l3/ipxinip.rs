//! IPX-in-IP Encapsulation (`ipxinip`) reverse decompiler.
//!
//! Standard: RFC 1234 / IANA 111.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `ipxinip` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ipxinip(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 30 {
        return None;
    }
    let checksum = c_be_u16(payload, 0)?;
    let ipxlen = c_be_u16(payload, 2)?;
    let hops = *payload.get(4)?;
    let pkttype = *payload.get(5)?;
    let dstnet = c_be_u32(payload, 6)?;
    let dstnode = payload.get(10..16)?;
    let dstsock = c_be_u16(payload, 16)?;
    let srcnet = c_be_u32(payload, 18)?;
    let srcnode = payload.get(22..28)?;
    let srcsock = c_be_u16(payload, 28)?;
    let mut tokens = String::from("ipxinip");
    push_if(&mut tokens, "checksum", checksum, 0xFFFF);
    push_if(&mut tokens, "ipxlen", ipxlen, 30);
    push_if(&mut tokens, "hops", hops, 0);
    push_if(&mut tokens, "pkttype", pkttype, 0);
    push_if(&mut tokens, "dstnet", dstnet, 0);
    push_bytes_if(&mut tokens, "dstnode", dstnode, &[0u8; 6]);
    push_if(&mut tokens, "dstsock", dstsock, 0);
    push_if(&mut tokens, "srcnet", srcnet, 0);
    push_bytes_if(&mut tokens, "srcnode", srcnode, &[0u8; 6]);
    push_if(&mut tokens, "srcsock", srcsock, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Ipxinip,
        tokens,
        residual_payload: payload.get(30..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
