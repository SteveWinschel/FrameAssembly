//! Fluentd Forward Protocol v1 (`fluentd`) reverse decompiler.
//!
//! Standard: Fluentd Forward Protocol v1 Spec (<https://github.com/fluent/fluentd/wiki/Forward-Protocol-Specification-v1>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `fluentd` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fluentd(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::fluentd::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Fluentd,
            tokens: String::from("fluentd"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
