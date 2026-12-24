//! Apache JServ Protocol v1.3 (`ajp13`) reverse decompiler.
//!
//! Standard: Apache Tomcat AJP/1.3 Wire Protocol (TCP 8009).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ajp13` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ajp13(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ajp13::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ajp13,
            tokens: String::from("ajp13"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
