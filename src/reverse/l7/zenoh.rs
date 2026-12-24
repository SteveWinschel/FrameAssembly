//! Eclipse Zenoh v1 Wire Protocol (`zenoh`) reverse decompiler.
//!
//! Standard: Eclipse Zenoh Protocol Specification (<https://zenoh.io/docs/manual/protocol/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `zenoh` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zenoh(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::zenoh::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Zenoh,
            tokens: String::from("zenoh"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
