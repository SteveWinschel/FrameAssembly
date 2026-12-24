//! Nasdaq SoupTCP v2.0 (`nasdaqsoup`) reverse decompiler.
//!
//! Standard: Nasdaq SoupTCP Version 2.0 Specification (LF-terminated ASCII).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `nasdaqsoup` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nasdaqsoup(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::nasdaqsoup::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Nasdaqsoup,
            tokens: String::from("nasdaqsoup"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
