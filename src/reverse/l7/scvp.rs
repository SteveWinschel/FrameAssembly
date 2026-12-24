//! Server-Based Certificate Validation Protocol (SCVP) (`scvp`) reverse decompiler.
//!
//! Standard: RFC 5055 (<https://datatracker.ietf.org/doc/html/rfc5055>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `scvp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_scvp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::scvp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Scvp,
            tokens: String::from("scvp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
