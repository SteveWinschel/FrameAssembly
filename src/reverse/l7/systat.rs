//! Active Users (SYSTAT) (`systat`) reverse decompiler.
//!
//! Standard: RFC 866 (<https://datatracker.ietf.org/doc/html/rfc866>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `systat` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_systat(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::systat::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Systat,
            tokens: String::from("systat"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
