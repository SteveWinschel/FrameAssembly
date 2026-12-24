//! OpenTelemetry Protocol (OTLP/HTTP) (`otlp`) reverse decompiler.
//!
//! Standard: OpenTelemetry OTLP Specification (<https://opentelemetry.io/docs/specs/otlp/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `otlp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_otlp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::otlp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Otlp,
            tokens: String::from("otlp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
