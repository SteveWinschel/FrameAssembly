//! HP Extended LLC (SAP 0xF8) (`hpextllc`) reverse decompiler.
//!
//! Standard: HP Extended LLC (DSAP/SSAP 0xF8).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `hpextllc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hpextllc(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::hpextllc::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Hpextllc,
            String::from("hpextllc"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 7 || payload.get(..3)? != [0xF8, 0xF8, 0x03] {
        return None;
    }
    let hpdata = payload.get(7..)?;
    let mut tokens = String::from("hpextllc");
    push_if(&mut tokens, "dxsap", c_be_u16(payload, 3)?, 0);
    push_if(&mut tokens, "sxsap", c_be_u16(payload, 5)?, 0);
    if hpdata != &def[7..16] && hpdata != &def[7..] {
        push_bytes_if(&mut tokens, "hpdata", hpdata, &def[7..16]);
    }
    Some(sd(Protocol::Hpextllc, tokens, Vec::new()))
}
