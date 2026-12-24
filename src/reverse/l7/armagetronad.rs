//! Armagetron Advanced Game Protocol (`armagetronad`) reverse decompiler.
//!
//! Standard: Armagetron Advanced Network Protocol (UDP 4533-4534).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `armagetronad` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_armagetronad(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::armagetronad::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Armagetronad,
            tokens: String::from("armagetronad"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
