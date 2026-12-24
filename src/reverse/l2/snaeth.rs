//! IBM SNA over Ethernet (0x80D5) (`snaeth`) reverse decompiler.
//!
//! Standard: IBM SNA Ethernet Type 0x80D5.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `snaeth` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_snaeth(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::snaeth::DEFAULT_BODY;
    if payload.len() < 6 {
        return None;
    }
    let snalen = c_be_u16(payload, 0)?;
    let padbyte = *payload.get(2)?;
    let dsap = *payload.get(3)?;
    let ssap = *payload.get(4)?;
    let ctrl = *payload.get(5)?;
    let mut tokens = String::from("snaeth");
    push_if(&mut tokens, "snalen", snalen, 3);
    push_if(&mut tokens, "padbyte", padbyte, 0);
    push_if(&mut tokens, "dsap", dsap, 4);
    push_if(&mut tokens, "ssap", ssap, 4);
    push_if(&mut tokens, "ctrl", ctrl, 3);
    let resid_start =
        if payload.len() >= def.len() && payload.get(6..def.len()) == def.get(6..def.len()) {
            def.len()
        } else {
            6usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Snaeth,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
