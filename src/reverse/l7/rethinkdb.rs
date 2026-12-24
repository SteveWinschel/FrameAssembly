//! RethinkDB V1_0 Wire Protocol (`rethinkdb`) reverse decompiler.
//!
//! Standard: RethinkDB Driver Protocol Spec (<https://rethinkdb.com/docs/writing-drivers/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `rethinkdb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rethinkdb(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::rethinkdb::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Rethinkdb,
            tokens: String::from("rethinkdb"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
