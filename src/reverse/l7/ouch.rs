//! Nasdaq OUCH Order Entry (`ouch`) reverse decompiler.
//!
//! Standard: Nasdaq OUCH 4.2 Protocol Specification.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ouch` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ouch(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ouch::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ouch,
            tokens: String::from("ouch"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
