//! DNS over TLS (DoT) (`dot`) reverse decompiler.
//!
//! Standard: RFC 7858 (<https://datatracker.ietf.org/doc/html/rfc7858>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `dot` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dot(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::dot::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Dot,
            tokens: String::from("dot"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
