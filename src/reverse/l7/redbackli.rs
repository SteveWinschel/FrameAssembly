//! Redback Lawful Intercept (`redbackli`) reverse decompiler.
//!
//! Standard: Redback/Ericsson SmartEdge Lawful Intercept AVP header (Wireshark packet-redbackli.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `redbackli` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_redbackli(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::redbackli::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Redbackli,
            tokens: String::from("redbackli"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
