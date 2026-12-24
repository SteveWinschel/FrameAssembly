//! AUTOSAR UDP Network Management (`autosarnm`) reverse decompiler.
//!
//! Standard: AUTOSAR Specification of UDP Network Management.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `autosarnm` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_autosarnm(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::autosarnm::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Autosarnm,
            tokens: String::from("autosarnm"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
