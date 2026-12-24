//! Bulk Data Transfer Protocol (NETBLT) (`netblt`) reverse decompiler.
//!
//! Standard: RFC 998 (IANA 30).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `netblt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_netblt(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let b0 = *payload.first()?;
    let version = (b0 >> 4) & 0x0F;
    let pkttype = b0 & 0x0F;
    let connid = c_be_u16(payload, 2)?;
    let seqnum = c_be_u32(payload, 4)?;
    let nbaltack = c_be_u32(payload, 8)?;
    let nbdport = c_be_u16(payload, 12)?;
    let nbsport = c_be_u16(payload, 14)?;
    let mut tokens = String::from("netblt");
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "pkttype", pkttype, 0);
    push_if(&mut tokens, "connid", connid, 1);
    push_if(&mut tokens, "seqnum", seqnum, 1);
    push_if(&mut tokens, "nbaltack", nbaltack, 0);
    push_if(&mut tokens, "nbdport", nbdport, 2);
    push_if(&mut tokens, "nbsport", nbsport, 1);
    Some(ProtocolDissection {
        protocol: Protocol::Netblt,
        tokens,
        residual_payload: payload.get(16..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
