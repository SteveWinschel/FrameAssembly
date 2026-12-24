//! VITA 49 VITA Radio Transport (VRT) (`vrt`) reverse decompiler.
//!
//! Standard: ANSI/VITA 49.0-2007 Radio Transport Standard (UDP 4991).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `vrt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vrt(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::vrt::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Vrt,
            tokens: String::from("vrt"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
