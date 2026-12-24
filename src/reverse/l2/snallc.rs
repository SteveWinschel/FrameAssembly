//! IBM SNA over IEEE 802.2 LLC (SAP 0x04) (`snallc`) reverse decompiler.
//!
//! Standard: IBM SNA / IEEE 802.2 (DSAP/SSAP 0x04).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `snallc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_snallc(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::snallc::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Snallc,
            String::from("snallc"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 3 {
        return None;
    }
    let dsap = *payload.first()?;
    let ssap = *payload.get(1)?;
    let ctrl = *payload.get(2)?;
    if !matches!(dsap, 0x04 | 0x08 | 0x0C | 0x40 | 0xC8)
        || !matches!(ssap, 0x04 | 0x08 | 0x0C | 0x40 | 0xC8)
    {
        return None;
    }
    let snadata = payload.get(3..)?;
    let mut tokens = String::from("snallc");
    push_if(&mut tokens, "dsap", dsap, 0x04);
    push_if(&mut tokens, "ssap", ssap, 0x04);
    push_if(&mut tokens, "ctrl", ctrl, 0x03);
    if snadata != &def[3..16] && snadata != &def[3..] {
        push_bytes_if(&mut tokens, "snadata", snadata, &def[3..16]);
    }
    Some(sd(Protocol::Snallc, tokens, Vec::new()))
}
