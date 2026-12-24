//! AllJoyn Name Service Protocol (`ajns`) reverse decompiler.
//!
//! Standard: AllJoyn Name Service v0/v1 (UDP/TCP 9956).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ajns` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ajns(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ajns::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ajns,
            tokens: String::from("ajns"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
