//! Realtek Layer 2 Protocol (`realtek`) reverse decompiler.
//!
//! Standard: Realtek Layer 2 Protocols (EtherType 0x8899).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `realtek` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_realtek(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::realtek::DEFAULT_BODY;
    let proto = *payload.first()?;
    if matches!(proto, 0x01..=0x03) {
        return None;
    }
    let mut tokens = String::from("realtek");
    push_if(&mut tokens, "proto", proto, 4);
    let resid_start =
        if payload.len() >= def.len() && payload.get(1..def.len()) == def.get(1..def.len()) {
            def.len()
        } else {
            1usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Realtek,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
