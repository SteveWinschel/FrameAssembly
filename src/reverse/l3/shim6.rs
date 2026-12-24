//! Shim6 Level 3 Multihoming Shim Protocol (`shim6`) reverse decompiler.
//!
//! Standard: RFC 5533.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if};
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `shim6` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_shim6(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let nexthdr = *payload.first()?;
    let hdrextlen = *payload.get(1)?;
    let b2 = *payload.get(2)?;
    let pbit = (b2 & 0x80) != 0;
    let msgtype = b2 & 0x7F;
    let checksum = c_be_u16(payload, 4)?;
    let ctag = c_be_u32(payload, 8)?;
    let nonce = c_be_u32(payload, 12)?;
    let mut tokens = String::from("shim6");
    push_if(&mut tokens, "nexthdr", nexthdr, 59);
    push_if(&mut tokens, "hdrextlen", hdrextlen, 1);
    push_bool_if(&mut tokens, "pbit", pbit, true);
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_hex(&mut tokens, "checksum", u64::from(checksum), 0, 4);
    push_if(&mut tokens, "ctag", ctag, 1);
    push_hex(&mut tokens, "nonce", u64::from(nonce), 0x1234_5678, 8);
    Some(ProtocolDissection {
        protocol: Protocol::Shim6,
        tokens,
        residual_payload: payload.get(16..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
