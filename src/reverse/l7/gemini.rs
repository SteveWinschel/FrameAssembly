//! Gemini Protocol (TLS 1.3 ALPN) (`gemini`) reverse decompiler.
//!
//! Standard: Project Gemini Specification (<https://geminiprotocol.net/docs/specification.gmi>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `gemini` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gemini(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::gemini::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Gemini,
            tokens: String::from("gemini"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
