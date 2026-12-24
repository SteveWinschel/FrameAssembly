//! NATO STANAG 5602 SIMPLE (`simple`) reverse decompiler.
//!
//! Standard: NATO STANAG 5602 (Standard Interface for Multiple Platform Link Evaluation).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `simple` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_simple(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::simple::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Simple,
            tokens: String::from("simple"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
