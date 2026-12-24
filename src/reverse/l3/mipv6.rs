//! Mobile IPv6 Mobility Header (MIPv6) (`mipv6`) reverse decompiler.
//!
//! Standard: RFC 6275 / RFC 5555 (UDP 5436).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `mipv6` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mipv6(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let nexthdr = *payload.first()?;
    let hdrlen = *payload.get(1)?;
    let mhtype = *payload.get(2)?;
    let checksum = c_be_u16(payload, 4)?;
    let mut tokens = String::from("mipv6");
    push_if(&mut tokens, "nexthdr", nexthdr, 59);
    push_if(&mut tokens, "mhtype", mhtype, 0);
    push_hex(&mut tokens, "checksum", u64::from(checksum), 0, 4);
    let consumed = if hdrlen >= 1 && payload.len() >= 16 {
        let seqno = c_be_u16(payload, 6)?;
        let homebit = (*payload.get(8)? & 0x40) != 0;
        let lifetime = c_be_u16(payload, 10)?;
        push_if(&mut tokens, "hdrlen", hdrlen, 1);
        push_if(&mut tokens, "seqno", seqno, 1);
        push_bool_if(&mut tokens, "homebit", homebit, false);
        push_if(&mut tokens, "lifetime", lifetime, 60);
        16usize
    } else {
        push_if(&mut tokens, "hdrlen", hdrlen, 0);
        8usize
    };
    Some(ProtocolDissection {
        protocol: Protocol::Mipv6,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
