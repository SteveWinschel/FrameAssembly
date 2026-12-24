//! ESA Enhanced Header Space (EHS) (`ehs`) reverse decompiler.
//!
//! Standard: NASA/ESA Enhanced HOSC System (EHS) Protocol.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ehs` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ehs(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ehs::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ehs,
            tokens: String::from("ehs"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
