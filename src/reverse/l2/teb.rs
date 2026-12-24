//! Transparent Ethernet Bridging Frame (0x6558) (`teb`) reverse decompiler.
//!
//! Standard: RFC 1701 / IEEE 802 (EtherType 0x6558).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::push_bytes_if;

/// Attempts to dissect a `teb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_teb(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::teb::DEFAULT_BODY;
    if payload.len() < 14 {
        return None;
    }
    let mut tokens = String::from("teb");
    push_bytes_if(&mut tokens, "innerframe", payload, def);
    Some(ProtocolDissection {
        protocol: Protocol::Teb,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
