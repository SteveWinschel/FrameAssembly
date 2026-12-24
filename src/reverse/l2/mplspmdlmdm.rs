//! MPLS Direct Loss + Delay Measurement (RFC 6374 DLM+DM) (`mplspmdlmdm`) reverse decompiler.
//!
//! Standard: RFC 6374 (GAL Label 13 + G-ACh 0x000D).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `mplspmdlmdm` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mplspmdlmdm(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::mplspmdlmdm::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Mplspmdlmdm,
            String::from("mplspmdlmdm"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 20
        || payload.get(..8)? != [0x00, 0x00, 0xD1, 0x01, 0x10, 0x00, 0x00, 0x0D]
        || c_be_u16(payload, 10)? != 0x004C
    {
        return None;
    }
    let residual = if payload.len() > def.len() {
        payload.get(def.len()..).unwrap_or(&[]).to_vec()
    } else {
        let tail = payload.get(20..).unwrap_or(&[]);
        if tail.iter().all(|&b| b == 0) {
            Vec::new()
        } else {
            tail.to_vec()
        }
    };
    let b8 = *payload.get(8)?;
    let b13 = *payload.get(13)?;
    let mut tokens = String::from("mplspmdlmdm");
    push_if(&mut tokens, "ver", b8 >> 4, 0);
    push_if(&mut tokens, "pmflags", b8 & 0x0F, 0);
    push_if(&mut tokens, "ctrlcode", *payload.get(9)?, 0);
    push_if(&mut tokens, "qtf", *payload.get(12)? >> 4, 0);
    push_if(&mut tokens, "rtf", b13 >> 4, 3);
    push_if(&mut tokens, "rptf", b13 & 0x0F, 3);
    push_if(&mut tokens, "sessionid", c_be_u32(payload, 16)?, 1);
    Some(sd(Protocol::Mplspmdlmdm, tokens, residual))
}
