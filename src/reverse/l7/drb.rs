//! Distributed Ruby (DRb) Protocol (`drb`) reverse decompiler.
//!
//! Standard: Ruby Standard Library DRb Wire Protocol (TCP 8787).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `drb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_drb(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::drb::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Drb,
            tokens: String::from("drb"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
