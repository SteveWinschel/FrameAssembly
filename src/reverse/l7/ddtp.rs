//! Dynamic DNS Tools Protocol (`ddtp`) reverse decompiler.
//!
//! Standard: DDT Dynamic DNS Tools Protocol v4 (UDP 1052).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ddtp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ddtp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ddtp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ddtp,
            tokens: String::from("ddtp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
