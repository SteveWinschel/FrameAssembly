//! RADIUS over TLS (RadSec) (`radsec`) reverse decompiler.
//!
//! Standard: RFC 6614 (<https://datatracker.ietf.org/doc/html/rfc6614>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `radsec` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_radsec(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::radsec::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Radsec,
            tokens: String::from("radsec"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
