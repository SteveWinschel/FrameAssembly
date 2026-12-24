//! MPLS Direct Loss Measurement (RFC 6374 DLM) (`mplspmdlm`) reverse decompiler.
//!
//! Standard: RFC 6374 (GAL Label 13 + G-ACh 0x000A).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `mplspmdlm` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mplspmdlm(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::mplspmdlm::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Mplspmdlm,
            String::from("mplspmdlm"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 48
        || payload.get(..8)? != [0x00, 0x00, 0xD1, 0x01, 0x10, 0x00, 0x00, 0x0A]
        || c_be_u16(payload, 10)? != 0x003C
    {
        return None;
    }
    let residual = if payload.len() > def.len() {
        payload.get(def.len()..).unwrap_or(&[]).to_vec()
    } else {
        let tail = payload.get(48..).unwrap_or(&[]);
        if tail.iter().all(|&b| b == 0) {
            Vec::new()
        } else {
            tail.to_vec()
        }
    };
    let b8 = *payload.get(8)?;
    let mut tokens = String::from("mplspmdlm");
    push_if(&mut tokens, "ver", b8 >> 4, 0);
    push_if(&mut tokens, "pmflags", b8 & 0x0F, 0);
    push_if(&mut tokens, "ctrlcode", *payload.get(9)?, 0);
    push_if(&mut tokens, "dflags", *payload.get(12)? >> 4, 0);
    push_if(&mut tokens, "otf", *payload.get(13)?, 0);
    push_if(&mut tokens, "sessionid", c_be_u32(payload, 16)?, 1);
    push_if(&mut tokens, "counter1", c_be_u64(payload, 32)?, 0);
    push_if(&mut tokens, "counter2", c_be_u64(payload, 40)?, 0);
    Some(sd(Protocol::Mplspmdlm, tokens, residual))
}
