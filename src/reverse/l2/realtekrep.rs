//! Realtek Echo Protocol (REP) (`realtekrep`) reverse decompiler.
//!
//! Standard: Realtek Layer 2 Protocols (EtherType 0x8899, proto 0x02).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `realtekrep` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_realtekrep(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::realtekrep::DEFAULT_BODY;
    if payload.len() < 2 || payload.first().copied() != Some(0x02) {
        return None;
    }
    let proto = *payload.first()?;
    let mut tokens = String::from("realtekrep");
    push_if(&mut tokens, "proto", proto, 2);
    let resid_start =
        if payload.len() >= def.len() && payload.get(1..def.len()) == def.get(1..def.len()) {
            def.len()
        } else {
            1usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Realtekrep,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
