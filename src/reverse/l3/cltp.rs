//! ISO 8602 Connectionless Transport Protocol (CLTP) (`cltp`) reverse decompiler.
//!
//! Standard: ISO 8602 / X.234 (IP proto 29, UD TPDU 0x40).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `cltp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cltp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::cltp::DEFAULT_BODY;
    if payload.len() < 2 || payload.get(1).copied() != Some(0x40) {
        return None;
    }
    let li = *payload.first()?;
    let tpdu = *payload.get(1)?;
    let mut tokens = String::from("cltp");
    push_if(&mut tokens, "li", li, 1);
    push_if(&mut tokens, "tpdu", tpdu, 0x40);
    let resid_start =
        if payload.len() >= def.len() && payload.get(2..def.len()) == def.get(2..def.len()) {
            def.len()
        } else {
            2usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Cltp,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
