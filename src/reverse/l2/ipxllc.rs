//! Novell IPX over IEEE 802.2 LLC (SAP 0xE0) (`ipxllc`) reverse decompiler.
//!
//! Standard: Novell IPX 802.2 LLC (DSAP/SSAP 0xE0).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `ipxllc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ipxllc(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::ipxllc::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Ipxllc,
            String::from("ipxllc"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 33 || payload.get(..3)? != [0xE0, 0xE0, 0x03] {
        return None;
    }
    let residual = if payload.len() > def.len() {
        payload.get(def.len()..).unwrap_or(&[]).to_vec()
    } else {
        let tail = payload.get(33..).unwrap_or(&[]);
        if tail.iter().all(|&b| b == 0) {
            Vec::new()
        } else {
            tail.to_vec()
        }
    };
    let mut tokens = String::from("ipxllc");
    push_if(&mut tokens, "checksum", c_be_u16(payload, 3)?, 0xFFFF);
    push_if(&mut tokens, "ipxlen", c_be_u16(payload, 5)?, 30);
    push_if(&mut tokens, "hops", *payload.get(7)?, 0);
    push_if(&mut tokens, "pkttype", *payload.get(8)?, 0);
    push_if(&mut tokens, "dstnet", c_be_u32(payload, 9)?, 0);
    push_if(&mut tokens, "dstsock", c_be_u16(payload, 19)?, 0);
    push_if(&mut tokens, "srcnet", c_be_u32(payload, 21)?, 0);
    push_if(&mut tokens, "srcsock", c_be_u16(payload, 31)?, 0);
    Some(sd(Protocol::Ipxllc, tokens, residual))
}
