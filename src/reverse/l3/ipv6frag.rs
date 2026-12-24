//! IPv6 Fragment Header (`ipv6frag`) reverse decompiler.
//!
//! Standard: RFC 8200 §4.5.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `ipv6frag` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ipv6frag(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let nxthdr = *payload.first()?;
    let reserved = *payload.get(1)?;
    let frag_word = c_be_u16(payload, 2)?;
    let offset = (frag_word >> 3) & 0x1FFF;
    let resbits = u8::try_from((frag_word >> 1) & 0x03).unwrap_or(0);
    let morefrags = (frag_word & 1) != 0;
    let fragid = c_be_u32(payload, 4)?;
    let fragdata = payload.get(8..).unwrap_or(&[]);
    let mut tokens = String::from("ipv6frag");
    push_if(&mut tokens, "nxthdr", nxthdr, 59);
    push_if(&mut tokens, "reserved", reserved, 0);
    push_if(&mut tokens, "offset", offset, 0);
    push_if(&mut tokens, "resbits", resbits, 0);
    push_bool_if(&mut tokens, "morefrags", morefrags, false);
    push_if(&mut tokens, "fragid", fragid, 0x1234_5678);
    push_bytes_if(&mut tokens, "fragdata", fragdata, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Ipv6frag,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
