//! MPLS Static PW MAC Withdraw (RFC 7392) (`mplsmac`) reverse decompiler.
//!
//! Standard: RFC 7392 (GAL Label 13 + G-ACh 0x0028).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `mplsmac` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mplsmac(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::mplsmac::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Mplsmac,
            String::from("mplsmac"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 17 || payload.get(..8)? != [0x00, 0x00, 0xD1, 0x01, 0x10, 0x00, 0x00, 0x28] {
        return None;
    }
    let tail = payload.get(17..).unwrap_or(&[]);
    let residual = if payload.len() > def.len() {
        payload.get(def.len()..).unwrap_or(&[]).to_vec()
    } else if tail.iter().all(|&b| b == 0) {
        Vec::new()
    } else {
        tail.to_vec()
    };
    let mut tokens = String::from("mplsmac");
    push_if(&mut tokens, "reserved", c_be_u16(payload, 8)?, 1);
    push_if(&mut tokens, "totaltlvlen", c_be_u16(payload, 10)?, 0);
    push_if(&mut tokens, "mwflags", *payload.get(12)?, 0);
    push_if(&mut tokens, "tlvseq", c_be_u32(payload, 13)?, 0);
    Some(sd(Protocol::Mplsmac, tokens, residual))
}
