//! Pegasus Lightweight Stream Control (`lsc`) reverse decompiler.
//!
//! Standard: Time Warner / Pegasus Lightweight Stream Control (LSC, CableLabs).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `lsc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lsc(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::lsc::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Lsc,
            tokens: String::from("lsc"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
