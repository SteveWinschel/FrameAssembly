//! Zipkin HTTP v2 JSON Spans (`zipkin`) reverse decompiler.
//!
//! Standard: Zipkin API v2 OpenAPI Spec (<https://zipkin.io/zipkin-api/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `zipkin` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zipkin(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::zipkin::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Zipkin,
            tokens: String::from("zipkin"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
