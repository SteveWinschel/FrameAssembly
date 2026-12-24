//! SEL Fast Meter Protocol (`selfm`) reverse decompiler.
//!
//! Standard: Schweitzer Engineering Laboratories SEL Fast Message Protocol (Wireshark packet-selfm.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `selfm` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_selfm(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::selfm::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Selfm,
            tokens: String::from("selfm"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
