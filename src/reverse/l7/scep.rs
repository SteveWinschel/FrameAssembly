//! Simple Certificate Enrollment Protocol (SCEP) (`scep`) reverse decompiler.
//!
//! Standard: RFC 8894 (<https://datatracker.ietf.org/doc/html/rfc8894>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `scep` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_scep(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::scep::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Scep,
            tokens: String::from("scep"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
