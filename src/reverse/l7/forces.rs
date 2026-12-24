//! IETF ForCES Protocol (`forces`) reverse decompiler.
//!
//! Standard: RFC 5810 Forwarding and Control Element Separation.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `forces` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_forces(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::forces::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Forces,
            tokens: String::from("forces"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
