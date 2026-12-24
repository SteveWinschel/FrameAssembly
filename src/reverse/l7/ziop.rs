//! CORBA Zipped Inter-ORB Protocol (ZIOP) (`ziop`) reverse decompiler.
//!
//! Standard: OMG CORBA ZIOP 1.0 Specification (formal/2011-11-04).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ziop` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ziop(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ziop::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ziop,
            tokens: String::from("ziop"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
