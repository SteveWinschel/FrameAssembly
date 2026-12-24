//! DNS over QUIC (DoQ) (`doq`) reverse decompiler.
//!
//! Standard: RFC 9250 (<https://datatracker.ietf.org/doc/html/rfc9250>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `doq` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_doq(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::doq::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Doq,
            tokens: String::from("doq"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
