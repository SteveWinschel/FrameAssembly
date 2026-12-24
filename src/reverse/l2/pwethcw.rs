//! MPLS PW Ethernet Control Word (RFC 4448/4385) (`pwethcw`) reverse decompiler.
//!
//! Standard: RFC 4385 / RFC 4448 (MPLS 0x8847 + CW nibble 0x0).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `pwethcw` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pwethcw(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::pwethcw::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Pwethcw,
            String::from("pwethcw"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 22 {
        return None;
    }
    let shim = c_be_u32(payload, 0)?;
    let label = shim >> 12;
    let b4 = *payload.get(4)?;
    let inner_et = c_be_u16(payload, 20)?;
    if label < 16
        || (shim & 0x0100) == 0
        || (b4 >> 4) != 0
        || !matches!(inner_et, 0x0800 | 0x86DD | 0x0806)
    {
        return None;
    }
    let residual = payload
        .get(def.len()..)
        .filter(|_| payload.get(8..def.len()) == Some(&def[8..]))
        .unwrap_or(&[])
        .to_vec();
    let b5 = *payload.get(5)?;
    let mut tokens = String::from("pwethcw");
    push_if(&mut tokens, "label", label, 100);
    push_if(&mut tokens, "flags", b4 & 0x0F, 0);
    push_if(&mut tokens, "frg", b5 >> 6, 0);
    push_if(&mut tokens, "cwlen", b5 & 0x3F, 0);
    push_if(&mut tokens, "cwseq", c_be_u16(payload, 6)?, 1);
    Some(sd(Protocol::Pwethcw, tokens, residual))
}
