//! MPLS Pseudowire OAM (RFC 6478) (`pwoam`) reverse decompiler.
//!
//! Standard: RFC 6478 (GAL Label 13 + G-ACh 0x0027).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `pwoam` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pwoam(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::pwoam::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Pwoam,
            String::from("pwoam"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 19 || payload.get(..8)? != [0x00, 0x00, 0xD1, 0x01, 0x10, 0x00, 0x00, 0x27] {
        return None;
    }
    let residual = if payload.len() > def.len() {
        payload.get(def.len()..).unwrap_or(&[]).to_vec()
    } else {
        let tail = payload.get(19..).unwrap_or(&[]);
        if tail.iter().all(|&b| b == 0) {
            Vec::new()
        } else {
            tail.to_vec()
        }
    };
    let mut tokens = String::from("pwoam");
    push_if(&mut tokens, "refreshtimer", c_be_u16(payload, 8)?, 1);
    push_if(&mut tokens, "totaltlvlen", c_be_u16(payload, 10)?, 0);
    push_if(&mut tokens, "oamflags", *payload.get(12)?, 0);
    push_if(&mut tokens, "tlvtype", c_be_u16(payload, 13)?, 0);
    push_if(&mut tokens, "code", c_be_u32(payload, 15)?, 0);
    Some(sd(Protocol::Pwoam, tokens, residual))
}
