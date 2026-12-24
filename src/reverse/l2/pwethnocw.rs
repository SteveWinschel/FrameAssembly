//! MPLS PW Ethernet No Control Word (RFC 4448) (`pwethnocw`) reverse decompiler.
//!
//! Standard: RFC 4448 (MPLS 0x8847 raw inner Ethernet).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `pwethnocw` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pwethnocw(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::pwethnocw::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Pwethnocw,
            String::from("pwethnocw"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 18 {
        return None;
    }
    let shim = c_be_u32(payload, 0)?;
    let label = shim >> 12;
    let inner_et = c_be_u16(payload, 16)?;
    if label < 16 || (shim & 0x0100) == 0 || !matches!(inner_et, 0x0800 | 0x86DD | 0x0806) {
        return None;
    }
    let inner = payload.get(4..)?;
    let mut tokens = String::from("pwethnocw");
    push_if(&mut tokens, "label", label, 100);
    push_bytes_if(&mut tokens, "innerframe", inner, &def[4..]);
    Some(sd(Protocol::Pwethnocw, tokens, Vec::new()))
}
