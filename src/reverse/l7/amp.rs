//! DTN Asynchronous Management Protocol (`amp`) reverse decompiler.
//!
//! Standard: CCSDS/IETF DTN Asynchronous Management Protocol (UDP 4557).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `amp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_amp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::amp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Amp,
            tokens: String::from("amp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
