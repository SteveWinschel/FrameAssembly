//! M17 Amateur Radio Digital Voice (`m17`) reverse decompiler.
//!
//! Standard: M17 Protocol Specification v1.0 (<https://spec.m17project.org/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `m17` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_m17(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::m17::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::M17,
            tokens: String::from("m17"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
