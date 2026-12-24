//! 29West LBT Reliable Unicast (`lbtru`) reverse decompiler.
//!
//! Standard: Informatica Ultra Messaging LBT-RU Wire Protocol (UDP 14360-14389).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `lbtru` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lbtru(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::lbtru::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Lbtru,
            tokens: String::from("lbtru"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
