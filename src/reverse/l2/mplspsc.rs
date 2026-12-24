//! MPLS-TP Protection State Coordination (RFC 6378 PSC) (`mplspsc`) reverse decompiler.
//!
//! Standard: RFC 6378 (GAL Label 13 + G-ACh 0x0024).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `mplspsc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mplspsc(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::mplspsc::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Mplspsc,
            String::from("mplspsc"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 14 || payload.get(..8)? != [0x00, 0x00, 0xD1, 0x01, 0x10, 0x00, 0x00, 0x24] {
        return None;
    }
    let residual = if payload.len() > def.len() {
        payload.get(def.len()..).unwrap_or(&[]).to_vec()
    } else {
        let tail = payload.get(14..).unwrap_or(&[]);
        if tail.iter().all(|&b| b == 0) {
            Vec::new()
        } else {
            tail.to_vec()
        }
    };
    let b8 = *payload.get(8)?;
    let b9 = *payload.get(9)?;
    let mut tokens = String::from("mplspsc");
    push_if(&mut tokens, "ver", (b8 >> 4) & 0x03, 1);
    push_if(&mut tokens, "req", b8 & 0x0F, 0);
    push_if(&mut tokens, "pt", b9 >> 6, 0);
    push_bool_if(&mut tokens, "rev", (b9 & 0x20) != 0, false);
    push_if(&mut tokens, "fpath", *payload.get(10)?, 0);
    push_if(&mut tokens, "dpath", *payload.get(11)?, 0);
    push_if(&mut tokens, "tlvlen", c_be_u16(payload, 12)?, 0);
    Some(sd(Protocol::Mplspsc, tokens, residual))
}
