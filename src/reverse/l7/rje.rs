//! Remote Job Entry (RJE) (`rje`) reverse decompiler.
//!
//! Standard: RFC 407 (<https://datatracker.ietf.org/doc/html/rfc407>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `rje` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rje(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::rje::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Rje,
            tokens: String::from("rje"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
