//! Banyan VINES over IEEE 802.2 LLC (SAP 0xBC) (`vinesllc`) reverse decompiler.
//!
//! Standard: Banyan VINES LLC (DSAP/SSAP 0xBC).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `vinesllc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vinesllc(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::vinesllc::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Vinesllc,
            String::from("vinesllc"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 4 || payload.get(..3)? != [0xBC, 0xBC, 0x03] {
        return None;
    }
    let vdata = payload.get(4..)?;
    let mut tokens = String::from("vinesllc");
    push_if(&mut tokens, "vproto", *payload.get(3)?, 2);
    if vdata != &def[4..30] && vdata != &def[4..] {
        push_bytes_if(&mut tokens, "vdata", vdata, &def[4..30]);
    }
    Some(sd(Protocol::Vinesllc, tokens, Vec::new()))
}
