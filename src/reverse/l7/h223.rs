//! ITU-T H.223 Multiplex (`h223`) reverse decompiler.
//!
//! Standard: ITU-T Recommendation H.223 (Annex A/B).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `h223` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_h223(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::h223::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::H223,
            tokens: String::from("h223"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
