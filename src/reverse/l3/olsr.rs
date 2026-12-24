//! Optimized Link State Routing Protocol (OLSR) (`olsr`) reverse decompiler.
//!
//! Standard: RFC 3626.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_hex, push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `olsr` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_olsr(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let pktlen = c_be_u16(payload, 0)?;
    let pktseq = c_be_u16(payload, 2)?;
    let msgtype = *payload.get(4)?;
    let vtime = *payload.get(5)?;
    let msgsize = c_be_u16(payload, 6)?;
    let orig = Ipv4Addr::new(
        *payload.get(8)?,
        *payload.get(9)?,
        *payload.get(10)?,
        *payload.get(11)?,
    );
    let hopttl = *payload.get(12)?;
    let hopcount = *payload.get(13)?;
    let msgseq = c_be_u16(payload, 14)?;
    let mut tokens = String::from("olsr");
    push_if(&mut tokens, "pktlen", pktlen, 16);
    push_if(&mut tokens, "pktseq", pktseq, 1);
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_hex(&mut tokens, "vtime", u64::from(vtime), 0x40, 2);
    push_if(&mut tokens, "msgsize", msgsize, 12);
    push_ip_if(&mut tokens, "origaddr", orig, Ipv4Addr::new(10, 0, 0, 1));
    push_if(&mut tokens, "hopttl", hopttl, 1);
    push_if(&mut tokens, "hopcount", hopcount, 0);
    push_if(&mut tokens, "msgseq", msgseq, 1);
    Some(ProtocolDissection {
        protocol: Protocol::Olsr,
        tokens,
        residual_payload: payload.get(16..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
