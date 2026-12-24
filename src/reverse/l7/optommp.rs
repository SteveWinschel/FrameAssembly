//! Opto 22 OptoMMP Memory Map Protocol (`optommp`) reverse decompiler.
//!
//! Standard: Opto 22 OptoMMP Protocol Guide (Doc 1465, UDP/TCP 2001).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `optommp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_optommp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::optommp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Optommp,
            tokens: String::from("optommp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
