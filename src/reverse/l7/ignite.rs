//! Apache Ignite Thin Client Protocol (`ignite`) reverse decompiler.
//!
//! Standard: Apache Ignite Binary Client Protocol (<https://ignite.apache.org/docs/latest/thin-clients/binary-client-protocol>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ignite` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ignite(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ignite::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ignite,
            tokens: String::from("ignite"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
