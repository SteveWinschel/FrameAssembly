//! OpenADR 2.0b / 3.0 (`openadr`) reverse decompiler.
//!
//! Standard: OpenADR 2.0b Profile Spec (<https://www.openadr.org/specification>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `openadr` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_openadr(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::openadr::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Openadr,
            tokens: String::from("openadr"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
