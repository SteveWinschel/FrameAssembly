//! X.25 over IEEE 802.2 LLC (SAP 0x7E) (`x25llc`) reverse decompiler.
//!
//! Standard: ISO 8208 / X.25 over LLC (DSAP/SSAP 0x7E).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `x25llc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_x25llc(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::x25llc::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::X25llc,
            String::from("x25llc"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 6 || payload.get(..3)? != [0x7E, 0x7E, 0x03] {
        return None;
    }
    let gfi_lcn = c_be_u16(payload, 3)?;
    let x25data = payload.get(6..)?;
    let mut tokens = String::from("x25llc");
    push_if(&mut tokens, "gfi", (gfi_lcn >> 12) as u8, 1);
    push_if(&mut tokens, "lcn", gfi_lcn & 0x0FFF, 1);
    push_if(&mut tokens, "pkttype", *payload.get(5)?, 0);
    if x25data != &def[6..20] && x25data != &def[6..] {
        push_bytes_if(&mut tokens, "x25data", x25data, &def[6..20]);
    }
    Some(sd(Protocol::X25llc, tokens, Vec::new()))
}
