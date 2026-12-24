//! Apache Etch Binary RPC Protocol (`etch`) reverse decompiler.
//!
//! Standard: Apache Etch Wire Protocol.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `etch` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_etch(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::etch::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Etch,
            tokens: String::from("etch"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
