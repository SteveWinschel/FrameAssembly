//! Open Sound Control (OSC 1.0/1.1) (`osc`) reverse decompiler.
//!
//! Standard: Open Sound Control 1.0/1.1 Specification (opensoundcontrol.stanford.edu).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `osc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_osc(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::osc::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Osc,
            tokens: String::from("osc"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
