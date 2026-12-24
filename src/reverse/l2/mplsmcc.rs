//! MPLS-TP Management Communication Channel (G-ACh 0x0001) (`mplsmcc`) reverse decompiler.
//!
//! Standard: RFC 5586 / RFC 5718 (GAL Label 13 + G-ACh Channel Type 0x0001).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `mplsmcc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mplsmcc(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::mplsmcc::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Mplsmcc,
            String::from("mplsmcc"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 8
        || payload.get(..4)? != [0x00, 0x00, 0xD1, 0x01]
        || (*payload.get(4)? >> 4) != 1
        || payload.get(5..8)? != [0x00, 0x00, 0x01]
    {
        return None;
    }
    let achver = *payload.get(4)? & 0x0F;
    let mccdata = payload.get(8..)?;
    let mut tokens = String::from("mplsmcc");
    push_if(&mut tokens, "achver", achver, 0);
    push_bytes_if(&mut tokens, "mccdata", mccdata, &def[8..]);
    Some(sd(Protocol::Mplsmcc, tokens, Vec::new()))
}
