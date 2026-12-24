//! IBM Remote Program Load over LLC (SAP 0xFC) (`rplllc`) reverse decompiler.
//!
//! Standard: IBM RPL (DSAP/SSAP 0xFC).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `rplllc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rplllc(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::rplllc::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Rplllc,
            String::from("rplllc"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 7 || payload.get(..3)? != [0xFC, 0xFC, 0x03] {
        return None;
    }
    if super::ibmrpl::dissect_ibmrpl(payload).is_some() && c_be_u16(payload, 3) != Some(17) {
        return None;
    }
    let rpldata = payload.get(7..)?;
    let mut tokens = String::from("rplllc");
    push_if(&mut tokens, "rpllen", c_be_u16(payload, 3)?, 17);
    push_if(&mut tokens, "rplcmd", c_be_u16(payload, 5)?, 1);
    if rpldata != &def[7..20] && rpldata != &def[7..] {
        push_bytes_if(&mut tokens, "rpldata", rpldata, &def[7..20]);
    }
    Some(sd(Protocol::Rplllc, tokens, Vec::new()))
}
