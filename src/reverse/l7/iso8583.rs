//! ISO 8583-1 Financial Card Message (`iso8583`) reverse decompiler.
//!
//! Standard: ISO 8583-1 (Financial Transaction Card Originated Messages).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `iso8583` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_iso8583(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::iso8583::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Iso8583,
            tokens: String::from("iso8583"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
