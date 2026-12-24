//! Digital Object Identifier Resolution Protocol (`doirp`) reverse decompiler.
//!
//! Standard: RFC 3652 Handle System / DONA DO-IRP (UDP/TCP 2641).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `doirp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_doirp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::doirp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Doirp,
            tokens: String::from("doirp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
