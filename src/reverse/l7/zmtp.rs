//! ZeroMQ Message Transport Protocol (ZMTP 3.x) (`zmtp`) reverse decompiler.
//!
//! Standard: ZeroMQ RFC 23/37 (ZMTP 3.0/3.1).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `zmtp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zmtp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::zmtp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Zmtp,
            tokens: String::from("zmtp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
