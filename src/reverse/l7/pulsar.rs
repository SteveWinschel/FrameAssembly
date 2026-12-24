//! Apache Pulsar Binary Protocol (`pulsar`) reverse decompiler.
//!
//! Standard: Apache Pulsar Binary Protocol Spec (<https://pulsar.apache.org/docs/developing-binary-protocol/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `pulsar` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pulsar(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::pulsar::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Pulsar,
            tokens: String::from("pulsar"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
