//! ITU-T V.150.1 Simple Packet Relay Transport (SPRT) (`sprt`) reverse decompiler.
//!
//! Standard: ITU-T Recommendation V.150.1 (SPRT).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `sprt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sprt(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::sprt::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Sprt,
            tokens: String::from("sprt"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
