//! Tarantool IPROTO Binary Protocol (`tarantool`) reverse decompiler.
//!
//! Standard: Tarantool IPROTO Spec (<https://www.tarantool.io/en/doc/latest/reference/internals/iproto/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `tarantool` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tarantool(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::tarantool::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Tarantool,
            tokens: String::from("tarantool"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
